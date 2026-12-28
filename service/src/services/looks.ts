/**
 * An application's look (maestro ADR-0088 §3.6, §3.8; US-0415): read, written and previewed here, on the
 * application's record. The rules are look/rules.ts; what needs the realm — that a link's host is the
 * application's own, and that no other application holds the name — is checked here.
 */
import type { ApplicationDocument } from '../models/index.js';
import type { Store, Transaction } from '../db/index.js';
import { withRecordTransaction } from '../record/index.js';
import { assertLinkHosts, assertNameFree, LookRefused, parseLook, redirectHosts, type ApplicationLook } from '../look/rules.js';
import { sha256Hex } from '../utils/hash.js';
import type { Logger } from '../utils/logger.js';
import { AdminServiceError } from './admin.js';

/** The counter every write of a look reads and advances, so two writes cannot both take one name. */
export const LOOK_GUARD = 'look-guard';

/** Who wrote, and by which door, as the audit entry names them. */
export interface LookWriter {
  subject?: string;
  /** The maestro principal behind the token, where it names one. */
  prn?: string;
  method: string;
  path: string;
}

export function createLookService(deps: { store: Store; logger?: Logger; now?: () => Date }) {
  const { store } = deps;
  const nowFn = deps.now ?? (() => new Date());

  async function application(applicationId: string): Promise<ApplicationDocument> {
    const found = await store.applications.get(applicationId);
    if (!found) throw new AdminServiceError('Application not found', 404, 'application_not_found');
    return found;
  }

  /** The look as it would be kept, or a `LookRefused` naming the field. */
  async function check(of: ApplicationDocument, raw: unknown): Promise<ApplicationLook> {
    const look = parseLook(raw);
    if (look.links) assertLinkHosts(look, redirectHosts(await store.clients.list(of._id)));
    if (look.name !== undefined) {
      const others = (await store.applications.list()).filter((a) => a._id !== of._id);
      assertNameFree(look, others.flatMap((a) => [a.name, ...(a.look?.name ? [a.look.name] : [])]));
    }
    return look;
  }

  return {
    async get(applicationId: string): Promise<ApplicationLook | null> {
      return (await application(applicationId)).look ?? null;
    },

    /** The application with the look as a save would keep it. Nothing is written. */
    async preview(applicationId: string, raw: unknown): Promise<ApplicationDocument> {
      const of = await application(applicationId);
      return { ...of, look: await check(of, raw) };
    },

    /**
     * Save a look, or remove it (`null`). The write and its audit entry, which names who made it, are one
     * transaction. An absent value is refused, so that an empty body removes nothing.
     */
    async set(applicationId: string, raw: unknown, by: LookWriter): Promise<ApplicationLook | null> {
      if (raw === undefined) throw new LookRefused('look', 'is required: a look, or null to remove it');
      const saved = await withRecordTransaction(store, async (tx: Transaction) => {
        store.counters.advance(tx, LOOK_GUARD, await store.counters.read(LOOK_GUARD), 1);
        const of = await application(applicationId);
        const look = raw === null ? undefined : await check(of, raw);
        const at = nowFn();
        store.applications.setLook(tx, applicationId, look, at);
        store.audit.put(tx, {
          at,
          principalSubject: by.subject,
          action: 'application.setLook',
          method: by.method,
          path: by.path,
          targetType: 'application',
          targetId: applicationId,
          status: 200,
          meta: {
            ...(by.prn ? { principal: by.prn } : {}),
            ...(look ? { fields: Object.keys(look), digest: sha256Hex(JSON.stringify(look)) } : { removed: true })
          }
        });
        return look ?? null;
      }, deps.logger);
      deps.logger?.info?.({ applicationId, removed: saved === null }, 'admin set application look');
      return saved;
    }
  };
}

export type LookService = ReturnType<typeof createLookService>;
