/* SPDX-License-Identifier: GPL-3.0-only */
#include <ntddk.h>
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <initguid.h>

/* Registered callout identifiers. BFE sublayer, context and filter keys are
 * per-user-mode-session, without persistence, and are never removed here. */
DEFINE_GUID(CorRedirectProvider, 0x2fb20486, 0x69b4, 0x4ef8, 0x8d, 0xf8, 0x5f, 0x9e, 0x7c, 0xfe, 0xba, 0xa6);
DEFINE_GUID(CorRedirectV4, 0xa593a47e, 0xacec, 0x43d8, 0x96, 0x73, 0xb0, 0xd5, 0x12, 0x9b, 0x70, 0x2e);
DEFINE_GUID(CorRedirectV6, 0x257a8745, 0xf63e, 0x43ef, 0xaf, 0xff, 0xf5, 0xe8, 0x6d, 0xe9, 0x92, 0x2a);

#define COR_ALL 0
#define COR_ONLY 1
#define COR_EXCLUDE 2
#define COR_MAX_POLICY (256 * 1024)
#define COR_MAX_IMAGE 65534
#define COR_MAX_APPS 128
#define COR_TAG 'fRoC'

/* Byte layout shared with the service. The fixed policy prefix is followed
 * by length-prefixed ALE blobs: protected applications first, then the scope.
 * The context carries the original sockaddr_storage values unchanged. */
typedef struct COR_POLICY {
    UCHAR magic[4];
    UCHAR generation[16];
    UCHAR proof[16];
    UINT32 target_pid;
    UINT16 port_v4;
    UINT16 port_v6;
    UCHAR mode;
    UCHAR bypass_count;
    UINT16 app_count;
} COR_POLICY;

typedef struct COR_CONTEXT {
    UCHAR magic[4];
    UCHAR generation[16];
    UCHAR proof[16];
    UINT32 source_pid;
    SOCKADDR_STORAGE source;
    SOCKADDR_STORAGE destination;
    UINT16 image_size;
    UCHAR image[ANYSIZE_ARRAY];
} COR_CONTEXT;

C_ASSERT(sizeof(COR_POLICY) == 48);
C_ASSERT(FIELD_OFFSET(COR_CONTEXT, image) == 298);

static HANDLE redirect_handle;
static UINT32 callout_v4;
static UINT32 callout_v6;
static KSPIN_LOCK diagnostic_lock;
static UINT32 next_diagnostic;

typedef enum COR_FAILURE { CorIdentity, CorSource, CorCapacity, CorAcquire, CorFailureCount } COR_FAILURE;
static struct {
    UCHAR generation[16];
    UINT64 counts[CorFailureCount];
} diagnostics[8];

static void report_failure(const COR_POLICY *policy, COR_FAILURE reason)
{
    KIRQL irql;
    UINT32 slot;
    UINT64 count;
    KeAcquireSpinLock(&diagnostic_lock, &irql);
    for (slot = 0; slot < RTL_NUMBER_OF(diagnostics); ++slot) {
        if (RtlCompareMemory(diagnostics[slot].generation, policy->generation, 16) == 16)
            break;
    }
    if (slot == RTL_NUMBER_OF(diagnostics)) {
        slot = next_diagnostic++ % RTL_NUMBER_OF(diagnostics);
        RtlZeroMemory(&diagnostics[slot], sizeof(diagnostics[slot]));
        RtlCopyMemory(diagnostics[slot].generation, policy->generation, 16);
    }
    count = ++diagnostics[slot].counts[reason];
    KeReleaseSpinLock(&diagnostic_lock, irql);
    if (count != 0 && (count & (count - 1)) == 0) {
        UINT32 generation[4];
        RtlCopyMemory(generation, policy->generation, sizeof(generation));
        DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_WARNING_LEVEL,
                   "COR capture: generation %08x%08x%08x%08x reason %u count %I64u\n",
                   generation[0], generation[1], generation[2], generation[3], reason, count);
    }
}

typedef enum COR_DECISION { CorBypass, CorReject, CorCapture } COR_DECISION;

static COR_DECISION classify_identity(const FWP_BYTE_BLOB *blob, const COR_POLICY *policy,
                                      const FWP_BYTE_BLOB *image)
{
    UINT32 offset = sizeof(*policy);
    UINT32 count = (UINT32)policy->bypass_count + policy->app_count;
    BOOLEAN selected = FALSE;
    BOOLEAN bypass = FALSE;
    BOOLEAN known = image != NULL && image->data != NULL && image->size != 0 &&
                    image->size <= COR_MAX_IMAGE && (image->size & 1) == 0;
    if (count > COR_MAX_APPS || policy->mode > COR_EXCLUDE ||
        (policy->mode == COR_ONLY && policy->app_count == 0))
        return CorReject;
    for (UINT32 i = 0; i < count; ++i) {
        UINT16 size;
        if (blob->size - offset < sizeof(size))
            return CorReject;
        RtlCopyMemory(&size, blob->data + offset, sizeof(size));
        offset += sizeof(size);
        if (size == 0 || (size & 1) != 0 || size > blob->size - offset)
            return CorReject;
        if (known && image->size == size &&
            RtlCompareMemory(image->data, blob->data + offset, size) == size) {
            if (i < policy->bypass_count)
                bypass = TRUE;
            else
                selected = TRUE;
        }
        offset += size;
    }
    if (offset != blob->size)
        return CorReject;
    if (bypass)
        return CorBypass;
    if (!known && policy->mode != COR_ALL)
        return CorReject;
    if ((policy->mode == COR_ONLY && !selected) || (policy->mode == COR_EXCLUDE && selected))
        return CorBypass;
    return CorCapture;
}

static void set_redirect_address(SOCKADDR_STORAGE *address, BOOLEAN v6, UINT16 port)
{
    RtlZeroMemory(address, sizeof(*address));
    if (v6) {
        SOCKADDR_IN6 *target = (SOCKADDR_IN6 *)address;
        target->sin6_family = AF_INET6;
        target->sin6_port = RtlUshortByteSwap(port);
        target->sin6_addr.u.Byte[15] = 1;
    } else {
        SOCKADDR_IN *target = (SOCKADDR_IN *)address;
        target->sin_family = AF_INET;
        target->sin_port = RtlUshortByteSwap(port);
        target->sin_addr.S_un.S_un_b.s_b1 = 127;
        target->sin_addr.S_un.S_un_b.s_b4 = 1;
    }
}

static void copy_original_address(SOCKADDR_STORAGE *output, const SOCKADDR_STORAGE *input)
{
    /* Copy the documented endpoint fields. Never carry opaque kernel padding
     * into the redirect context returned to user mode. */
    RtlZeroMemory(output, sizeof(*output));
    output->ss_family = input->ss_family;
    if (input->ss_family == AF_INET) {
        const SOCKADDR_IN *from = (const SOCKADDR_IN *)input;
        SOCKADDR_IN *to = (SOCKADDR_IN *)output;
        to->sin_port = from->sin_port;
        to->sin_addr = from->sin_addr;
    } else if (input->ss_family == AF_INET6) {
        const SOCKADDR_IN6 *from = (const SOCKADDR_IN6 *)input;
        SOCKADDR_IN6 *to = (SOCKADDR_IN6 *)output;
        to->sin6_port = from->sin6_port;
        to->sin6_addr = from->sin6_addr;
        to->sin6_scope_id = from->sin6_scope_id;
    }
}

static BOOLEAN source_for_loopback_listener(const SOCKADDR_STORAGE *source, BOOLEAN v6)
{
    /* Routing an unbound socket to loopback can determine its actual source.
     * An explicitly non-loopback bind needs a listener at that address. */
    if (v6) {
        static const UCHAR loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        const SOCKADDR_IN6 *address = (const SOCKADDR_IN6 *)source;
        return source->ss_family == AF_INET6 && address->sin6_port != 0 &&
            address->sin6_scope_id == 0 &&
            RtlCompareMemory(address->sin6_addr.u.Byte, loopback, sizeof(loopback)) == sizeof(loopback);
    }
    const SOCKADDR_IN *address = (const SOCKADDR_IN *)source;
    return source->ss_family == AF_INET && address->sin_port != 0 &&
        address->sin_addr.S_un.S_un_b.s_b1 == 127;
}

static void NTAPI classify(const FWPS_INCOMING_VALUES0 *values,
    const FWPS_INCOMING_METADATA_VALUES0 *metadata, void *layer_data,
    const void *classify_context, const FWPS_FILTER1 *filter, UINT64 flow_context,
    FWPS_CLASSIFY_OUT0 *out)
{
    UINT64 handle;
    FWPS_CONNECT_REQUEST0 *request = NULL;
    COR_CONTEXT *context;
    const FWP_BYTE_BLOB *policy_blob;
    const FWP_BYTE_BLOB *image = NULL;
    COR_POLICY policy;
    COR_DECISION decision;
    UINT32 pid = 0;
    UINT16 image_size = 0;
    BOOLEAN v6 = values->layerId == FWPS_LAYER_ALE_CONNECT_REDIRECT_V6;
    UINT16 app_index = (UINT16)(v6 ? FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_APP_ID
                                  : FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_APP_ID);
    UINT16 flags_index = (UINT16)(v6 ? FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_FLAGS
                                    : FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_FLAGS);
    UINT16 port;
    UNREFERENCED_PARAMETER(layer_data);
    UNREFERENCED_PARAMETER(flow_context);

    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE))
        return;
    out->actionType = FWP_ACTION_CONTINUE;
    if (values->valueCount <= app_index || values->valueCount <= flags_index)
        goto reject;
    if (values->incomingValue[flags_index].value.type == FWP_UINT32 &&
        (values->incomingValue[flags_index].value.uint32 & FWP_CONDITION_FLAG_IS_LOOPBACK))
        return;
    if (FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE) &&
        FwpsQueryConnectionRedirectState0(metadata->redirectRecords, redirect_handle, NULL) !=
            FWPS_CONNECTION_NOT_REDIRECTED)
        return;

    if (filter->providerContext == NULL || filter->providerContext->type != FWPM_GENERAL_CONTEXT)
        goto reject;
    policy_blob = filter->providerContext->dataBuffer;
    if (policy_blob == NULL || policy_blob->data == NULL || policy_blob->size < sizeof(policy) ||
        policy_blob->size > COR_MAX_POLICY)
        goto reject;
    RtlCopyMemory(&policy, policy_blob->data, sizeof(policy));
    if (RtlCompareMemory(policy.magic, "CAP1", 4) != 4 || policy.target_pid == 0)
        goto reject;

    if (values->incomingValue[app_index].value.type == FWP_BYTE_BLOB_TYPE)
        image = values->incomingValue[app_index].value.byteBlob;
    decision = classify_identity(policy_blob, &policy, image);
    if (decision == CorBypass)
        return;
    if (decision == CorReject) {
        report_failure(&policy, CorIdentity);
        goto reject;
    }

    if (FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_PROCESS_ID) &&
        metadata->processId <= (UINT32)-1)
        pid = (UINT32)metadata->processId;
    if (pid == 0 && policy.mode != COR_ALL) {
        report_failure(&policy, CorIdentity);
        goto reject;
    }
    if (pid != 0 && image != NULL && image->data != NULL && image->size <= COR_MAX_IMAGE &&
        (image->size & 1) == 0)
        image_size = (UINT16)image->size;
    port = v6 ? policy.port_v6 : policy.port_v4;
    if (port == 0 || classify_context == NULL) {
        report_failure(&policy, CorAcquire);
        goto reject;
    }

    /* Use nonpaged storage at the classify IRQL. WFP owns this context only
     * after it is applied to a writable connect request. */
    context = ExAllocatePool2(POOL_FLAG_NON_PAGED, FIELD_OFFSET(COR_CONTEXT, image) + image_size, COR_TAG);
    if (context == NULL) {
        report_failure(&policy, CorCapacity);
        goto reject;
    }
    if (!NT_SUCCESS(FwpsAcquireClassifyHandle0((void *)classify_context, 0, &handle))) {
        report_failure(&policy, CorAcquire);
        ExFreePoolWithTag(context, COR_TAG);
        goto reject;
    }
    if (!NT_SUCCESS(FwpsAcquireWritableLayerDataPointer0(handle, filter->filterId, 0,
                                                        (void **)&request, out))) {
        report_failure(&policy, CorAcquire);
        FwpsReleaseClassifyHandle0(handle);
        ExFreePoolWithTag(context, COR_TAG);
        goto reject;
    }

    if (!source_for_loopback_listener(&request->localAddressAndPort, v6)) {
        report_failure(&policy, CorSource);
        FwpsApplyModifiedLayerData0(handle, request, 0);
        FwpsReleaseClassifyHandle0(handle);
        ExFreePoolWithTag(context, COR_TAG);
        if (policy.mode != COR_ALL)
            goto reject;
        out->actionType = FWP_ACTION_CONTINUE;
        out->rights |= FWPS_RIGHT_ACTION_WRITE;
        return;
    }

    RtlCopyMemory(context->magic, "WFP1", 4);
    RtlCopyMemory(context->generation, policy.generation, sizeof(context->generation));
    RtlCopyMemory(context->proof, policy.proof, sizeof(context->proof));
    context->source_pid = pid;
    copy_original_address(&context->source, &request->localAddressAndPort);
    copy_original_address(&context->destination, &request->remoteAddressAndPort);
    context->image_size = image_size;
    if (image_size != 0)
        RtlCopyMemory(context->image, image->data, image_size);
    set_redirect_address(&request->remoteAddressAndPort, v6, port);
    request->localRedirectTargetPID = policy.target_pid;
    request->localRedirectHandle = redirect_handle;
    request->localRedirectContext = context;
    request->localRedirectContextSize = FIELD_OFFSET(COR_CONTEXT, image) + image_size;
    FwpsApplyModifiedLayerData0(handle, request, 0);
    FwpsReleaseClassifyHandle0(handle);
    out->actionType = FWP_ACTION_PERMIT;
    if (!(filter->flags & FWPS_FILTER_FLAG_CLEAR_ACTION_RIGHT))
        out->rights |= FWPS_RIGHT_ACTION_WRITE;
    return;

reject:
    out->actionType = FWP_ACTION_BLOCK;
    out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

static NTSTATUS NTAPI notify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static void unregister(UINT32 *callout)
{
    LARGE_INTEGER delay;
    BOOLEAN reported = FALSE;
    delay.QuadPart = -1000000; /* 100 ms relative */
    while (*callout != 0) {
        NTSTATUS status = FwpsCalloutUnregisterById0(*callout);
        if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND) {
            *callout = 0;
            return;
        }
        /* These connect callouts associate no FWPS flow contexts. The
         * module cannot return from unload while a callback can execute. */
        if (!reported) {
            DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL,
                       "COR capture: callout unregister pending (0x%08x)\n", (UINT32)status);
            reported = TRUE;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
}

static void unload(PDRIVER_OBJECT driver)
{
    unregister(&callout_v6);
    unregister(&callout_v4);
    if (redirect_handle != NULL)
        FwpsRedirectHandleDestroy0(redirect_handle);
    if (driver->DeviceObject != NULL)
        IoDeleteDevice(driver->DeviceObject);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    PDEVICE_OBJECT device;
    FWPS_CALLOUT1 callout = {0};
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registry_path);
    KeInitializeSpinLock(&diagnostic_lock);
    /* An unnamed device has no user-facing I/O or control interface. */
    status = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_NETWORK, 0, FALSE, &device);
    if (!NT_SUCCESS(status))
        return status;
    driver->DriverUnload = unload;
    status = FwpsRedirectHandleCreate0(&CorRedirectProvider, 0, &redirect_handle);
    if (NT_SUCCESS(status)) {
        callout.classifyFn = classify;
        callout.notifyFn = notify;
        callout.calloutKey = CorRedirectV4;
        status = FwpsCalloutRegister1(device, &callout, &callout_v4);
    }
    if (NT_SUCCESS(status)) {
        callout.calloutKey = CorRedirectV6;
        status = FwpsCalloutRegister1(device, &callout, &callout_v6);
    }
    if (!NT_SUCCESS(status))
        unload(driver);
    return status;
}
