import { configureSinks, activateInterceptors, restoreInterceptors, GuardConfig, SecretConfig } from './sinks';

let isGuarded = false;
let originalEnv: any = undefined;

/**
 * Wraps process.env in a Proxy to monitor and prevent access to secret keys in forbidden contexts (e.g. browser),
 * and registers network/console interceptors to audit leaks.
 */
export function guardEnv(config: GuardConfig = {}): void {
  const publicKeys = new Set(config.public || []);
  const secretsMap: Record<string, string> = {};
  const configsMap: Record<string, SecretConfig> = {};

  const autoRegex = /SECRET|KEY|TOKEN|PASSWORD|PASS|AUTH|PWD|DATABASE|DSN|CREDENTIALS/i;

  const getEnvVar = (key: string): string | undefined => {
    if (typeof process !== 'undefined' && process.env) {
      return process.env[key];
    }
    return undefined;
  };

  // 1. Gather all secrets based on configuration or auto-detection
  if (Array.isArray(config.secrets)) {
    for (const key of config.secrets) {
      const val = getEnvVar(key);
      if (val) {
        secretsMap[key] = val;
        configsMap[key] = {};
      }
    }
  } else if (config.secrets && typeof config.secrets === 'object') {
    for (const [key, secretCfg] of Object.entries(config.secrets)) {
      const val = getEnvVar(key);
      if (val) {
        secretsMap[key] = val;
        configsMap[key] = secretCfg;
      }
    }
  } else {
    // Auto-detect secrets from process.env
    if (typeof process !== 'undefined' && process.env) {
      for (const [key, value] of Object.entries(process.env)) {
        if (!value) continue;
        if (publicKeys.has(key)) continue;

        // Skip common framework public prefixes
        if (key.startsWith('NEXT_PUBLIC_') || key.startsWith('VITE_') || key.startsWith('PUBLIC_')) {
          continue;
        }

        if (autoRegex.test(key)) {
          secretsMap[key] = value;
          configsMap[key] = {};
        }
      }
    }
  }

  // 2. Proxy process.env if available and not already proxied
  if (!isGuarded && typeof process !== 'undefined' && process.env) {
    originalEnv = process.env;
    isGuarded = true;
    const isBrowser = typeof window !== 'undefined';

    const handler: ProxyHandler<typeof process.env> = {
      get(target, prop, receiver) {
        if (typeof prop !== 'string') {
          return Reflect.get(target, prop, receiver);
        }

        const value = Reflect.get(target, prop, receiver);

        if (secretsMap[prop]) {
          if (isBrowser) {
            throw new Error(`[EnvVaultGuard] Security Violation: Attempted to access secret environment variable "${prop}" in a browser/client-side context.`);
          }
        }

        return value;
      },
      set(target, prop, value, receiver) {
        const success = Reflect.set(target, prop, value, receiver);
        if (success && typeof prop === 'string') {
          // Keep active secrets sync'd if a new/modified secret is written
          const hasExplicitConfig = config.secrets && (
            Array.isArray(config.secrets) ? config.secrets.includes(prop) : prop in config.secrets
          );
          const isAutoSecret = !config.secrets &&
            !publicKeys.has(prop) &&
            !prop.startsWith('NEXT_PUBLIC_') &&
            !prop.startsWith('VITE_') &&
            !prop.startsWith('PUBLIC_') &&
            autoRegex.test(prop);

          if (hasExplicitConfig || isAutoSecret) {
            if (typeof value === 'string' && value) {
              secretsMap[prop] = value;
              if (!configsMap[prop]) {
                configsMap[prop] = {};
              }
            } else {
              delete secretsMap[prop];
            }
            // Update sinks config dynamically
            configureSinks(
              secretsMap,
              configsMap,
              config.defaultAction || 'throw',
              config.onLeakDetected
            );
          }
        }
        return success;
      }
    };

    process.env = new Proxy(originalEnv, handler);
  }

  // 3. Configure and activate the sinks monkey patches
  configureSinks(
    secretsMap,
    configsMap,
    config.defaultAction || 'throw',
    config.onLeakDetected
  );
  activateInterceptors();
}

/**
 * Restores original process.env and unbinds all monkey patches.
 */
export function unguardEnv(): void {
  if (!isGuarded) return;
  isGuarded = false;

  restoreInterceptors();

  if (originalEnv && typeof process !== 'undefined') {
    process.env = originalEnv;
    originalEnv = undefined;
  }
}
