import { scanForSecrets, maskSecrets } from '../utils/match';

export interface SecretConfig {
  action?: 'throw' | 'warn' | 'mask';
  allowedUrls?: (string | RegExp)[];
}

export interface LeakContext {
  key: string;
  value: string;
  sink: 'fetch' | 'xhr' | 'http' | 'console' | 'stdout' | 'stderr';
  destination?: string;
  payload?: any;
}

export interface GuardConfig {
  secrets?: string[] | Record<string, SecretConfig>;
  public?: string[];
  defaultAction?: 'throw' | 'warn' | 'mask';
  onLeakDetected?: (context: LeakContext) => void | 'throw' | 'warn' | 'mask';
}

// Module state
let activeSecrets: Record<string, string> = {};
let secretConfigs: Record<string, SecretConfig> = {};
let defaultAction: 'throw' | 'warn' | 'mask' = 'throw';
let onLeakDetectedCallback: GuardConfig['onLeakDetected'] = undefined;

let isInterceptorsActive = false;
let isChecking = false;

// Saved original functions
let originalFetch: any = undefined;
let originalXhrOpen: any = undefined;
let originalXhrSend: any = undefined;
let originalHttpRequest: any = undefined;
let originalHttpsRequest: any = undefined;
const originalConsole: Record<string, any> = {};
let originalStdoutWrite: any = undefined;
let originalStderrWrite: any = undefined;

export function configureSinks(
  secrets: Record<string, string>,
  configs: Record<string, SecretConfig>,
  defAction: 'throw' | 'warn' | 'mask',
  onLeak?: GuardConfig['onLeakDetected']
) {
  activeSecrets = { ...secrets };
  secretConfigs = { ...configs };
  defaultAction = defAction;
  onLeakDetectedCallback = onLeak;
}

/**
 * Checks if a destination URL is whitelisted for a specific secret.
 */
function isUrlAllowed(urlStr: string, key: string): boolean {
  const config = secretConfigs[key];
  if (!config || !config.allowedUrls) {
    return false;
  }
  for (const pattern of config.allowedUrls) {
    if (typeof pattern === 'string') {
      if (urlStr.includes(pattern)) return true;
    } else if (pattern instanceof RegExp) {
      if (pattern.test(urlStr)) return true;
    }
  }
  return false;
}

/**
 * Handle a detected secret leak.
 * Decides whether to throw, warn, or mask based on config and callback.
 */
function handleLeak(context: LeakContext): 'throw' | 'warn' | 'mask' {
  // If we are checking URLs and it's whitelisted, we do nothing ('mask' / 'throw' / 'warn' are skipped, return allowed)
  if (context.destination && isUrlAllowed(context.destination, context.key)) {
    return 'mask'; // Actually, return standard execution (no action/leak response)
  }

  // 1. Run user callback if defined
  if (onLeakDetectedCallback) {
    const override = onLeakDetectedCallback(context);
    if (override) return override;
  }

  // 2. Secret specific action
  const config = secretConfigs[context.key];
  if (config && config.action) {
    return config.action;
  }

  // 3. Fallback to default action
  return defaultAction;
}

/**
 * Print warning using the original safe console to avoid infinite loops.
 */
function safeWarn(message: string) {
  const warnFn = originalConsole['warn'] || console.warn;
  warnFn(`[EnvVaultGuard Warning] ${message}`);
}

export function activateInterceptors() {
  if (isInterceptorsActive) return;
  isInterceptorsActive = true;

  // --- Browser Fetch Interceptor ---
  if (typeof globalThis !== 'undefined' && globalThis.fetch) {
    originalFetch = globalThis.fetch;
    globalThis.fetch = async function(input, init) {
      if (isChecking) {
        return originalFetch.call(this, input, init);
      }

      isChecking = true;
      try {
        const urlStr = typeof input === 'string' ? input : (input instanceof URL ? input.toString() : (input ? input.url : ''));
        
        // Scan URL and Init for secrets
        const urlLeak = scanForSecrets(urlStr, activeSecrets);
        const initLeak = scanForSecrets(init, activeSecrets);
        const leak = urlLeak || initLeak;

        if (leak) {
          const context: LeakContext = {
            key: leak.key,
            value: leak.value,
            sink: 'fetch',
            destination: urlStr,
            payload: { input, init }
          };

          // Check if this URL is whitelisted
          if (isUrlAllowed(urlStr, leak.key)) {
            // URL is explicitly allowed for this secret, let it pass
            return originalFetch.call(this, input, init);
          }

          const action = handleLeak(context);
          if (action === 'throw') {
            throw new Error(`[EnvVaultGuard] Blocked fetch request: Secret "${leak.key}" leak detected.`);
          } else if (action === 'warn') {
            safeWarn(`Secret "${leak.key}" leak detected in fetch request to: ${urlStr}`);
          } else if (action === 'mask') {
            const maskedInput = typeof input === 'string' 
              ? maskSecrets(input, activeSecrets)
              : (input instanceof URL 
                  ? new URL(maskSecrets(input.toString(), activeSecrets))
                  : input);
            const maskedInit = maskSecrets(init, activeSecrets);
            return originalFetch.call(this, maskedInput as any, maskedInit);
          }
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
          throw err;
        }
        // If it's a different error, safeWarn it or throw
        safeWarn(`Error while analyzing fetch request: ${err}`);
      } finally {
        isChecking = false;
      }

      return originalFetch.call(this, input, init);
    };
  }

  // --- XMLHttpRequest Interceptor ---
  if (typeof XMLHttpRequest !== 'undefined') {
    const proto = XMLHttpRequest.prototype;
    originalXhrOpen = proto.open;
    originalXhrSend = proto.send;

    proto.open = function(this: any, method: string, url: string | URL, ...args: any[]) {
      if (isChecking) {
        return originalXhrOpen.apply(this, [method, url, ...args] as any);
      }

      isChecking = true;
      try {
        const urlStr = typeof url === 'string' ? url : url.toString();
        const leak = scanForSecrets(urlStr, activeSecrets);
        if (leak) {
          const context: LeakContext = {
            key: leak.key,
            value: leak.value,
            sink: 'xhr',
            destination: urlStr,
            payload: { method, url }
          };

          if (!isUrlAllowed(urlStr, leak.key)) {
            const action = handleLeak(context);
            if (action === 'throw') {
              throw new Error(`[EnvVaultGuard] Blocked XMLHttpRequest open: Secret "${leak.key}" leak detected.`);
            } else if (action === 'warn') {
              safeWarn(`Secret "${leak.key}" leak detected in XMLHttpRequest URL: ${urlStr}`);
            } else if (action === 'mask') {
              url = maskSecrets(urlStr, activeSecrets);
            }
          }
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
          throw err;
        }
        safeWarn(`Error while analyzing XMLHttpRequest open: ${err}`);
      } finally {
        isChecking = false;
      }

      this._envVaultGuardUrl = url; // save for send check
      return originalXhrOpen.apply(this, [method, url, ...args] as any);
    };

    proto.send = function(this: any, body?: any) {
      if (isChecking) {
        return originalXhrSend.call(this, body);
      }

      isChecking = true;
      try {
        const urlStr = this._envVaultGuardUrl || '';
        const leak = scanForSecrets(body, activeSecrets);
        if (leak) {
          const context: LeakContext = {
            key: leak.key,
            value: leak.value,
            sink: 'xhr',
            destination: urlStr,
            payload: body
          };

          if (!isUrlAllowed(urlStr, leak.key)) {
            const action = handleLeak(context);
            if (action === 'throw') {
              throw new Error(`[EnvVaultGuard] Blocked XMLHttpRequest send: Secret "${leak.key}" leak detected.`);
            } else if (action === 'warn') {
              safeWarn(`Secret "${leak.key}" leak detected in XMLHttpRequest body to: ${urlStr}`);
            } else if (action === 'mask') {
              body = maskSecrets(body, activeSecrets);
            }
          }
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
          throw err;
        }
        safeWarn(`Error while analyzing XMLHttpRequest send: ${err}`);
      } finally {
        isChecking = false;
      }

      return originalXhrSend.call(this, body);
    };
  }

  // --- Node http/https Interceptor ---
  if (typeof process !== 'undefined' && typeof require !== 'undefined') {
    try {
      // Use dynamic require/import to prevent bundling errors in browser bundle environments
      const http = require('http');
      const https = require('https');

      originalHttpRequest = http.request;
      originalHttpsRequest = https.request;

      const makePatchedRequest = (originalReq: any, protocol: string) => {
        return function(this: any, ...args: any[]) {
          if (isChecking) {
            return originalReq.apply(this, args);
          }

          let options: any = {};
          let urlStrOrObj: any = null;
          let callback: any = undefined;

          // Parse arguments
          if (typeof args[0] === 'string' || (args[0] && typeof args[0] === 'object' && 'href' in args[0])) {
            urlStrOrObj = args[0];
            if (typeof args[1] === 'object') {
              options = args[1];
              callback = args[2];
            } else if (typeof args[1] === 'function') {
              callback = args[1];
            }
          } else {
            options = args[0] || {};
            callback = args[1];
          }

          isChecking = true;
          let destinationUrl = '';
          try {
            const host = options.host || options.hostname || 'localhost';
            const port = options.port ? `:${options.port}` : '';
            const path = options.path || '/';
            destinationUrl = urlStrOrObj 
              ? (typeof urlStrOrObj === 'string' ? urlStrOrObj : urlStrOrObj.href)
              : `${protocol}//${host}${port}${path}`;

            const urlLeak = scanForSecrets(destinationUrl, activeSecrets);
            const headersLeak = scanForSecrets(options.headers, activeSecrets);
            const leak = urlLeak || headersLeak;

            if (leak) {
              const context: LeakContext = {
                key: leak.key,
                value: leak.value,
                sink: 'http',
                destination: destinationUrl,
                payload: options
              };

              if (!isUrlAllowed(destinationUrl, leak.key)) {
                const action = handleLeak(context);
                if (action === 'throw') {
                  throw new Error(`[EnvVaultGuard] Blocked Node HTTP request: Secret "${leak.key}" leak detected.`);
                } else if (action === 'warn') {
                  safeWarn(`Secret "${leak.key}" leak detected in Node HTTP request to: ${destinationUrl}`);
                } else if (action === 'mask') {
                  if (urlStrOrObj) {
                    if (typeof urlStrOrObj === 'string') {
                      args[0] = maskSecrets(urlStrOrObj, activeSecrets);
                    } else {
                      // It's a URL object
                      urlStrOrObj.href = maskSecrets(urlStrOrObj.href, activeSecrets);
                    }
                  }
                  options = maskSecrets(options, activeSecrets);
                  if (urlStrOrObj) {
                    args[1] = options;
                  } else {
                    args[0] = options;
                  }
                }
              }
            }
          } catch (err) {
            if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
              throw err;
            }
            safeWarn(`Error while analyzing Node HTTP request: ${err}`);
          } finally {
            isChecking = false;
          }

          // Invoke request to get ClientRequest object
          const req = originalReq.apply(this, args);

          // Monkey patch write and end of ClientRequest
          const originalWrite = req.write;
          const originalEnd = req.end;

          req.write = function(this: any, chunk: any, encoding: any, cb: any) {
            if (isChecking) {
              return originalWrite.call(this, chunk, encoding, cb);
            }
            isChecking = true;
            try {
              const leak = scanForSecrets(chunk, activeSecrets);
              if (leak) {
                const context: LeakContext = {
                  key: leak.key,
                  value: leak.value,
                  sink: 'http',
                  destination: destinationUrl,
                  payload: chunk
                };

                if (!isUrlAllowed(destinationUrl, leak.key)) {
                  const action = handleLeak(context);
                  if (action === 'throw') {
                    throw new Error(`[EnvVaultGuard] Blocked HTTP request body write: Secret "${leak.key}" leak detected.`);
                  } else if (action === 'warn') {
                    safeWarn(`Secret "${leak.key}" leak detected in HTTP request body to: ${destinationUrl}`);
                  } else if (action === 'mask') {
                    chunk = maskSecrets(chunk, activeSecrets);
                  }
                }
              }
            } catch (err) {
              if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
                throw err;
              }
              safeWarn(`Error while analyzing HTTP request body write: ${err}`);
            } finally {
              isChecking = false;
            }
            return originalWrite.call(this, chunk, encoding, cb);
          };

          req.end = function(this: any, chunk: any, encoding: any, cb: any) {
            if (isChecking) {
              return originalEnd.call(this, chunk, encoding, cb);
            }

            // Normalize end arguments: end(cb), end(chunk, cb), end(chunk, encoding, cb)
            let actualChunk = chunk;
            let actualEncoding = encoding;
            let actualCb = cb;

            if (typeof chunk === 'function') {
              actualChunk = undefined;
              actualCb = chunk;
            } else if (typeof encoding === 'function') {
              actualEncoding = undefined;
              actualCb = encoding;
            }

            isChecking = true;
            try {
              if (actualChunk) {
                const leak = scanForSecrets(actualChunk, activeSecrets);
                if (leak) {
                  const context: LeakContext = {
                    key: leak.key,
                    value: leak.value,
                    sink: 'http',
                    destination: destinationUrl,
                    payload: actualChunk
                  };

                  if (!isUrlAllowed(destinationUrl, leak.key)) {
                    const action = handleLeak(context);
                    if (action === 'throw') {
                      throw new Error(`[EnvVaultGuard] Blocked HTTP request body end: Secret "${leak.key}" leak detected.`);
                    } else if (action === 'warn') {
                      safeWarn(`Secret "${leak.key}" leak detected in HTTP request body end to: ${destinationUrl}`);
                    } else if (action === 'mask') {
                      actualChunk = maskSecrets(actualChunk, activeSecrets);
                    }
                  }
                }
              }
            } catch (err) {
              if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
                throw err;
              }
              safeWarn(`Error while analyzing HTTP request body end: ${err}`);
            } finally {
              isChecking = false;
            }
            return originalEnd.call(this, actualChunk, actualEncoding, actualCb);
          };

          return req;
        };
      };

      http.request = makePatchedRequest(originalHttpRequest, 'http:');
      https.request = makePatchedRequest(originalHttpsRequest, 'https:');
    } catch {
      // Node http modules not available or failed to patch
    }
  }

  // --- Console Interceptor ---
  if (typeof console !== 'undefined') {
    const consoleMethods = ['log', 'info', 'warn', 'error', 'debug', 'trace', 'dir', 'table'] as const;

    for (const method of consoleMethods) {
      const orig = (console as any)[method];
      if (orig) {
        originalConsole[method] = orig;
        (console as any)[method] = function(this: any, ...args: any[]) {
          if (isChecking) {
            return orig.apply(this, args);
          }

          isChecking = true;
          try {
            const leak = scanForSecrets(args, activeSecrets);
            if (leak) {
              const context: LeakContext = {
                key: leak.key,
                value: leak.value,
                sink: 'console',
                payload: args
              };

              const action = handleLeak(context);
              if (action === 'throw') {
                throw new Error(`[EnvVaultGuard] Blocked console.${method} output: Secret "${leak.key}" leak detected.`);
              } else if (action === 'warn') {
                safeWarn(`Secret "${leak.key}" leak detected in console.${method} call.`);
              } else if (action === 'mask') {
                const maskedArgs = args.map(arg => maskSecrets(arg, activeSecrets));
                return orig.apply(this, maskedArgs);
              }
            }
          } catch (err) {
            if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
              throw err;
            }
            // Use safe warn
            const warnFn = originalConsole['warn'] || orig;
            warnFn.call(console, `[EnvVaultGuard Warning] Error while checking console.${method}: ${err}`);
          } finally {
            isChecking = false;
          }

          return orig.apply(this, args);
        };
      }
    }
  }

  // --- Node stdout/stderr write Interceptor ---
  if (typeof process !== 'undefined' && process.stdout && process.stdout.write) {
    originalStdoutWrite = process.stdout.write;
    (process.stdout as any).write = function(this: any, chunk: any, encoding: any, callback: any) {
      if (isChecking) {
        return originalStdoutWrite.call(this, chunk, encoding, callback);
      }

      isChecking = true;
      try {
        const leak = scanForSecrets(chunk, activeSecrets);
        if (leak) {
          const context: LeakContext = {
            key: leak.key,
            value: leak.value,
            sink: 'stdout',
            payload: chunk
          };

          const action = handleLeak(context);
          if (action === 'throw') {
            throw new Error(`[EnvVaultGuard] Blocked process.stdout.write: Secret "${leak.key}" leak detected.`);
          } else if (action === 'warn') {
            const warnFn = originalConsole['warn'] || console.warn;
            warnFn(`[EnvVaultGuard Warning] Secret "${leak.key}" leak detected in process.stdout.write.`);
          } else if (action === 'mask') {
            chunk = maskSecrets(chunk, activeSecrets);
          }
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
          throw err;
        }
        // fail silently or warning
      } finally {
        isChecking = false;
      }

      return originalStdoutWrite.call(this, chunk, encoding, callback);
    };
  }

  if (typeof process !== 'undefined' && process.stderr && process.stderr.write) {
    originalStderrWrite = process.stderr.write;
    (process.stderr as any).write = function(this: any, chunk: any, encoding: any, callback: any) {
      if (isChecking) {
        return originalStderrWrite.call(this, chunk, encoding, callback);
      }

      isChecking = true;
      try {
        const leak = scanForSecrets(chunk, activeSecrets);
        if (leak) {
          const context: LeakContext = {
            key: leak.key,
            value: leak.value,
            sink: 'stderr',
            payload: chunk
          };

          const action = handleLeak(context);
          if (action === 'throw') {
            throw new Error(`[EnvVaultGuard] Blocked process.stderr.write: Secret "${leak.key}" leak detected.`);
          } else if (action === 'warn') {
            const warnFn = originalConsole['warn'] || console.warn;
            warnFn(`[EnvVaultGuard Warning] Secret "${leak.key}" leak detected in process.stderr.write.`);
          } else if (action === 'mask') {
            chunk = maskSecrets(chunk, activeSecrets);
          }
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('[EnvVaultGuard]')) {
          throw err;
        }
      } finally {
        isChecking = false;
      }

      return originalStderrWrite.call(this, chunk, encoding, callback);
    };
  }
}

export function restoreInterceptors() {
  if (!isInterceptorsActive) return;
  isInterceptorsActive = false;

  // Restore fetch
  if (typeof globalThis !== 'undefined' && originalFetch) {
    globalThis.fetch = originalFetch;
  }

  // Restore XMLHttpRequest
  if (typeof XMLHttpRequest !== 'undefined') {
    XMLHttpRequest.prototype.open = originalXhrOpen;
    XMLHttpRequest.prototype.send = originalXhrSend;
  }

  // Restore http/https
  if (typeof process !== 'undefined' && typeof require !== 'undefined') {
    try {
      const http = require('http');
      const https = require('https');
      if (originalHttpRequest) http.request = originalHttpRequest;
      if (originalHttpsRequest) https.request = originalHttpsRequest;
    } catch {}
  }

  // Restore console
  if (typeof console !== 'undefined') {
    for (const [method, orig] of Object.entries(originalConsole)) {
      (console as any)[method] = orig;
    }
  }

  // Restore stdout/stderr
  if (typeof process !== 'undefined' && process.stdout && originalStdoutWrite) {
    process.stdout.write = originalStdoutWrite;
  }
  if (typeof process !== 'undefined' && process.stderr && originalStderrWrite) {
    process.stderr.write = originalStderrWrite;
  }
}
