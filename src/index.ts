export { guardEnv, unguardEnv } from './runtime/guard';
export {
  SecretConfig,
  GuardConfig,
  LeakContext,
  activateInterceptors,
  restoreInterceptors,
} from './runtime/sinks';

export { envVaultGuardVite, VitePluginOptions } from './bundler/vite';
export { EnvVaultGuardWebpack, WebpackPluginOptions } from './bundler/webpack';

export { scanForSecrets, maskSecrets, isSecretValueValid } from './utils/match';
export { default as vitePlugin } from './bundler/vite';
export { default as WebpackPlugin } from './bundler/webpack';
