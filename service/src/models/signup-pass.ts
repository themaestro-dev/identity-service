/**
 * An application's word that the holder may sign up when the week is full (maestro ADR-0101 §6). It names
 * no person. Stored as `realm#signup_pass` / `<_id>`, where the id is the SHA-256 of the pass: the pass
 * itself is shown once, to the service that asked, and kept nowhere.
 */
export interface SignupPassDocument {
  _id: string;
  applicationId: string;
  expiresAt: Date;
  createdAt?: Date;
}
