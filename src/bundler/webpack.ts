import { isSecretValueValid } from '../utils/match';

export interface WebpackPluginOptions {
  /**
   * Explicit list of environment variable names to treat as secrets.
   * If not provided, it auto-detects from process.env (variables containing SECRET, KEY, TOKEN, PASSWORD, etc.).
   */
  secrets?: string[];
  /**
   * Whether to throw a compilation/build error when a leak is detected.
   * If set to false, it will output a warning instead. Default is true.
   */
  errorOnLeak?: boolean;
}

/**
 * Webpack plugin that scans generated assets for static references to secrets,
 * and scans final bundle contents for absolute secret values.
 */
export class EnvVaultGuardWebpack {
  private options: WebpackPluginOptions;

  constructor(options: WebpackPluginOptions = {}) {
    this.options = options;
  }

  apply(compiler: any) {
    const errorOnLeak = this.options.errorOnLeak !== false;

    // Resolve secret keys to watch
    let secretKeys = this.options.secrets || [];
    if (secretKeys.length === 0 && typeof process !== 'undefined') {
      const autoRegex = /SECRET|KEY|TOKEN|PASSWORD|PASS|AUTH|PWD|DATABASE|DSN|CREDENTIALS/i;
      secretKeys = Object.keys(process.env).filter(key => {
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

    // Tap into the Webpack emit hook, which executes before assets are output to directory
    compiler.hooks.emit.tapAsync('EnvVaultGuardWebpackPlugin', (compilation: any, callback: () => void) => {
      try {
        for (const [assetName, asset] of Object.entries(compilation.assets)) {
          if (!asset || typeof (asset as any).source !== 'function') {
            continue;
          }

          const content = (asset as any).source();
          const sourceStr = typeof content === 'string' ? content : content.toString('utf8');

          // 1. Scan for static references to secrets (e.g., process.env.SECRET)
          for (const key of secretKeys) {
            const refRegex = new RegExp(`\\bprocess\\.env\\.${key}\\b`, 'g');
            if (refRegex.test(sourceStr)) {
              const errMsg = `[EnvVaultGuard] Compile-time Leak Detected: Asset "${assetName}" contains references to "process.env.${key}".`;
              if (errorOnLeak) {
                compilation.errors.push(new Error(errMsg));
              } else {
                compilation.warnings.push(new Error(`[Warning] ${errMsg}`));
              }
            }
          }

          // 2. Scan for absolute secret values (e.g. if the secret got inlined)
          for (const [key, value] of Object.entries(secretsMap)) {
            if (sourceStr.includes(value)) {
              const errMsg = `[EnvVaultGuard] Build Aborted: Secret value of "${key}" was detected in asset "${assetName}".`;
              if (errorOnLeak) {
                compilation.errors.push(new Error(errMsg));
              } else {
                compilation.warnings.push(new Error(`[Warning] ${errMsg}`));
              }
            }
          }
        }
      } catch (err: any) {
        compilation.errors.push(new Error(`[EnvVaultGuard] Error during audit: ${err.message}`));
      }

      callback();
    });
  }
}

export default EnvVaultGuardWebpack;
