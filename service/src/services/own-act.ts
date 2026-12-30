/**
 * The audit entry of an act a person does on their own account with their own token: their subject, no
 * client credential, and `own` in the `self` seat, as `connection.end` is (`services/connections.ts`). Ids
 * and counts only: no address and no provider subject.
 */
import type { AuditLogDocument } from '../models/index.js';

export function ownActEntry(args: {
  at: Date;
  action: string;
  method: string;
  path: string;
  userId: string;
  /** The token's `sub`. */
  subject: string;
  /** The person's maestro principal id, with the record wired. */
  principal?: string;
  meta?: Record<string, unknown>;
}): Omit<AuditLogDocument, '_id'> {
  return {
    at: args.at,
    principalSubject: args.subject,
    action: args.action,
    method: args.method,
    path: args.path,
    targetType: 'user',
    targetId: args.userId,
    status: 200,
    meta: {
      ...(args.principal ? { principal: args.principal } : {}),
      person: args.principal ?? args.userId,
      ...args.meta,
      seat: 'self',
      own: true
    }
  };
}
