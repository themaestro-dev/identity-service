import { describe, it, expect } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { buildSeed, toSeedYaml, passwordEnvVar, type DumpApplication, type DumpCredential, type DumpUser, type DumpAssignment } from '../scripts/dump-seed.js';
import { parseSeedConfig } from '../src/services/seed-config.js';

// Live applications (ADR-0020: the product-level unit) with their credentials, users, and assignments:
// a machine (client_credentials) credential under one app and a human (password) credential under another,
// plus a local user assigned to the human app.
const applications: DumpApplication[] = [
  { _id: 'telemetry', name: 'Telemetry' },
  { _id: 'demo', name: 'Demo', audience: 'demo-workspace', roles: [{ key: 'member' }], resources: ['https://demo-mcp.fps4.nl/mcp'] }
];
const credentials: DumpCredential[] = [
  { _id: 'telemetry-ingest', applicationId: 'telemetry', name: 'Ingest', grantTypes: ['client_credentials'], scopes: ['telemetry:write'], isConfidential: true, subject: 'runtime', claims: { role: 'product_runtime' } },
  { _id: 'demo-web', applicationId: 'demo', name: 'Demo Web', grantTypes: ['password'], isConfidential: false }
];
const users: DumpUser[] = [
  { _id: 'u-demo', email: 'demo@fps4.nl', status: 'active' }
];
const assignments: DumpAssignment[] = [
  { userId: 'u-demo', applicationId: 'demo', roles: ['member'] }
];

describe('dump-seed', () => {
  it('round-trips through parseSeedConfig (applications only, no users)', () => {
    const seed = buildSeed(applications, credentials, users, assignments, { includeUsers: false });
    const yaml = toSeedYaml(seed);
    const reparsed = parseSeedConfig(parseYaml(yaml));

    expect(reparsed.applications.map((a) => a.id)).toEqual(['telemetry', 'demo']);
    const ingest = reparsed.applications[0].credentials![0];
    expect(ingest).toMatchObject({ id: 'telemetry-ingest', isConfidential: true, subject: 'runtime', claims: { role: 'product_runtime' } });
    // Secrets are never exported, and users are excluded by default.
    expect(ingest.secret).toBeUndefined();
    expect(reparsed.users.length).toBe(0);
    // A seed run REPLACES the resource registry, so a dump that lost it would empty the live one on
    // re-apply (ADR-0009 Phase 2).
    expect(reparsed.applications[1].resources).toEqual(['https://demo-mcp.fps4.nl/mcp']);
  });

  it('warns about every confidential credential dumped without a secret', () => {
    const { warnings } = buildSeed(applications, credentials, users, assignments, { includeUsers: false });
    expect(warnings.some((w) => w.includes('telemetry-ingest') && w.includes('confidential'))).toBe(true);
  });

  it("warns that an application's look is left out of the file, and writes none of it", () => {
    const withLook = applications.map((a) => (a._id === 'demo' ? { ...a, look: { heading: 'Welcome to Demo' } } : a));
    const seed = buildSeed(withLook, credentials, users, assignments, { includeUsers: false });
    const left = seed.warnings.filter((w) => w.includes('look'));
    expect(left).toHaveLength(1);
    expect(left[0]).toContain("application 'demo'");
    expect(left[0]).toContain('does NOT hold');
    expect(left[0]).toContain('/admin/v1/applications/demo/look');
    expect(toSeedYaml(seed)).not.toContain('Welcome to Demo');
    expect(buildSeed(applications, credentials, users, assignments, { includeUsers: false }).warnings.some((w) => w.includes('look'))).toBe(false);
  });

  it('emits ${ENV} password placeholders and loads once those env vars are set', () => {
    const seed = buildSeed(applications, credentials, users, assignments, { includeUsers: true });
    const yaml = toSeedYaml(seed);
    const envVar = passwordEnvVar('demo@fps4.nl');
    expect(yaml).toContain(`\${${envVar}}`);

    // Unset env → parse throws (eager interpolation); set env → loads cleanly.
    expect(() => parseSeedConfig(parseYaml(yaml), {})).toThrow();
    const cfg = parseSeedConfig(parseYaml(yaml), { [envVar]: 'correct-horse-battery' });
    expect(cfg.users[0]?.email).toBe('demo@fps4.nl');
    // The subject survives the round-trip, so a realm loaded from the dump issues the same `sub`.
    expect(cfg.users[0]?.id).toBe('u-demo');
    // The dumped assignment survives the round-trip keyed on the application (ADR-0020).
    expect(cfg.users[0]?.assignments).toEqual([{ application: 'demo', roles: ['member'] }]);
  });
});
