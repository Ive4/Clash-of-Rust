import harmonyOwners from './OwnerResolution.test';
import applicationScope from './ApplicationScope.test';

export default function testsuite(): void {
  applicationScope();
  harmonyOwners();
}
