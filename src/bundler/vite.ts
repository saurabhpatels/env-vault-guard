import { isSecretValueValid } from '../utils/match';

export interface VitePluginOptions {
  /**
   * Explicit list of environment variable names to treat as secrets.
   * If not provided, it auto-detects from process.env (variables containing SECRET, KEY, TOKEN, PASSWORD, etc.).
   */
  secrets?: string[];
  /**
   * Files/paths to exclude from the compile-time source code reference scan.
   * Note: The final bundle chunks are always scanned regardless of this setting.
   */
  excludeFiles?: (string | RegExp)[];
  /**
   * Whether to throw a compilation/build error when a leak is detected.
   * If set to false, it will output a warning instead. Default is true.
   */
  errorOnLeak?: boolean;
}

/**
 * Vite / Rollup plugin that scans source files for static references to secrets,
 * and scans final generated bundle chunks for absolute secret values.
 */
export function envVaultGuardVite(options: VitePluginOptions = {}): any {
  const errorOnLeak = options.errorOnLeak !== false;
  const excludeFiles = options.excludeFiles || [/node_modules/];

  // Resolve secret keys to watch
  let secretKeys = options.secrets || [];
  if (secretKeys.length === 0 && typeof process !== 'undefined') {
    const autoRegex = /SECRET|KEY|TOKEN|PASSWORD|PASS|AUTH|PWD|DATABASE|DSN|CREDENTIALS/i;
    secretKeys = Object.keys(process.env).filter(key => {
      // Expose typical frontend public variables from scanning
      if (key.startsWith('VITE_') || key.startsWith('NEXT_PUBLIC_') || key.startsWith('PUBLIC_')) {
        return false;
      }
      return autoRegex.test(key);
    });
  }

  // Pre-fetch secret values for scanning output chunks
  const secretsMap: Record<string, string> = {};
  for (const key of secretKeys) {
    if (typeof process !== 'undefined' && process.env[key]) {
      const val = process.env[key]!;
      if (isSecretValueValid(val)) {
        secretsMap[key] = val;
      }
    }
  }

  return {
    name: 'vite-plugin-env-vault-guard',

    // 1. Scan source code module transformation for static references to secrets
    transform(code: string, id: string) {
      // Check if file is excluded from source-level checks
      for (const pattern of excludeFiles) {
        if (typeof pattern === 'string' && id.includes(pattern)) return null;
        if (pattern instanceof RegExp && pattern.test(id)) return null;
      }

      // Check if code contains process.env.SECRET_KEY or import.meta.env.SECRET_KEY
      for (const key of secretKeys) {
        const regex = new RegExp(`\\b(process\\.env|import\\.meta\\.env)\\.${key}\\b`, 'g');
        if (regex.test(code)) {
          const errMsg = `[EnvVaultGuard] Compile-time Leak Detected: File "${id}" references secret environment variable "${key}".`;
          if (errorOnLeak) {
            throw new Error(errMsg);
          } else {
            console.warn(`[EnvVaultGuard Warning] ${errMsg}`);
          }
        }
      }
      return null;
    },

    // 2. Scan generated output bundles for absolute secret values
    generateBundle(_options: any, bundle: any) {
      for (const [fileName, chunk] of Object.entries(bundle)) {
        let chunkCode = '';
        if (chunk && typeof chunk === 'object') {
          if ('code' in chunk) {
            chunkCode = (chunk as any).code;
          } else if ('source' in chunk) {
            chunkCode = typeof (chunk as any).source === 'string'
              ? (chunk as any).source
              : (chunk as any).source.toString('utf8');
          }
        }

        if (!chunkCode) continue;

        for (const [key, value] of Object.entries(secretsMap)) {
          if (chunkCode.includes(value)) {
            const errMsg = `[EnvVaultGuard] Build Aborted: Secret value of "${key}" was detected in bundled output chunk "${fileName}".`;
            if (errorOnLeak) {
              throw new Error(errMsg);
            } else {
              console.warn(`[EnvVaultGuard Warning] ${errMsg}`);
            }
          }
        }
      }
    }
  };
}
export default envVaultGuardVite;
