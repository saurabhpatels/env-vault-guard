import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { envVaultGuardVite, EnvVaultGuardWebpack } from '../src/index';

describe('env-vault-guard compile-time bundler plugins', () => {
  beforeEach(() => {
    process.env.SUPER_SECRET = 'my_top_secret_val_456';
  });

  afterEach(() => {
    delete process.env.SUPER_SECRET;
  });

  describe('Vite Plugin', () => {
    it('throws during transform if file references secret environment variable', () => {
      const plugin = envVaultGuardVite({
        secrets: ['SUPER_SECRET'],
        errorOnLeak: true,
      });

      expect(() => {
        plugin.transform('const key = process.env.SUPER_SECRET;', 'src/index.js');
      }).toThrow(/references secret environment variable "SUPER_SECRET"/);
    });

    it('does not throw during transform if file references safe variables', () => {
      const plugin = envVaultGuardVite({
        secrets: ['SUPER_SECRET'],
      });

      expect(() => {
        plugin.transform('const key = process.env.SAFE_VAR;', 'src/index.js');
      }).not.toThrow();
    });

    it('throws in generateBundle if secret value is inlined into output chunk', () => {
      const plugin = envVaultGuardVite({
        secrets: ['SUPER_SECRET'],
        errorOnLeak: true,
      });

      // Simulate a chunk containing the literal secret value
      const bundle = {
        'index.js': {
          code: 'const token = "my_top_secret_val_456"; console.log(token);',
        },
      };

      expect(() => {
        plugin.generateBundle({}, bundle);
      }).toThrow(/Secret value of "SUPER_SECRET" was detected in bundled output chunk "index.js"/);
    });

    it('does not throw in generateBundle if no secret values are leaked', () => {
      const plugin = envVaultGuardVite({
        secrets: ['SUPER_SECRET'],
        errorOnLeak: true,
      });

      const bundle = {
        'index.js': {
          code: 'const token = "safe_public_token"; console.log(token);',
        },
      };

      expect(() => {
        plugin.generateBundle({}, bundle);
      }).not.toThrow();
    });
  });

  describe('Webpack Plugin', () => {
    it('pushes error to compilation if asset contains references or absolute secret values', () => {
      const plugin = new EnvVaultGuardWebpack({
        secrets: ['SUPER_SECRET'],
        errorOnLeak: true,
      });

      // Mock Webpack compiler
      let tapCallback: any = null;
      const compiler = {
        hooks: {
          emit: {
            tapAsync: (_name: string, cb: any) => {
              tapCallback = cb;
            },
          },
        },
      };

      plugin.apply(compiler as any);
      expect(tapCallback).toBeTypeOf('function');

      // Test 1: Leak via reference
      const compilationRef = {
        assets: {
          'bundle.js': {
            source: () => 'const key = process.env.SUPER_SECRET;',
          },
        },
        errors: [] as Error[],
        warnings: [] as Error[],
      };

      tapCallback(compilationRef, () => {});
      expect(compilationRef.errors.length).toBe(1);
      expect(compilationRef.errors[0].message).toContain('references to "process.env.SUPER_SECRET"');

      // Test 2: Leak via absolute value
      const compilationVal = {
        assets: {
          'bundle.js': {
            source: () => 'const secret = "my_top_secret_val_456";',
          },
        },
        errors: [] as Error[],
        warnings: [] as Error[],
      };

      tapCallback(compilationVal, () => {});
      expect(compilationVal.errors.length).toBe(1);
      expect(compilationVal.errors[0].message).toContain('Secret value of "SUPER_SECRET" was detected');
    });
  });
});
