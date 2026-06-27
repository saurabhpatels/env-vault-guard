const COMMON_PUBLIC_VALUES = new Set([
  'true',
  'false',
  'null',
  'undefined',
  'production',
  'development',
  'test',
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
]);

/**
 * Checks if a value is eligible to be scanned as a secret.
 * Prevents false positives by ignoring short or extremely common values.
 */
export function isSecretValueValid(value: any): boolean {
  if (typeof value !== 'string') {
    return false;
  }
  const trimmed = value.trim();
  if (trimmed.length < 4) {
    return false;
  }
  if (COMMON_PUBLIC_VALUES.has(trimmed.toLowerCase())) {
    return false;
  }
  return true;
}

interface FoundSecret {
  key: string;
  value: string;
}

/**
 * Recursively scans a payload (string, object, buffer, etc.) for any registered secret values.
 * Returns the first secret found, or null if none are found.
 */
export function scanForSecrets(
  payload: any,
  secrets: Record<string, string>,
  visited = new WeakSet<any>()
): FoundSecret | null {
  if (payload === null || payload === undefined) {
    return null;
  }

  // Handle Buffer
  if (typeof Buffer !== 'undefined' && Buffer.isBuffer(payload)) {
    try {
      const decoded = payload.toString('utf8');
      return scanForSecrets(decoded, secrets, visited);
    } catch {
      return null;
    }
  }

  // Handle String
  if (typeof payload === 'string') {
    for (const [key, value] of Object.entries(secrets)) {
      if (!isSecretValueValid(value)) {
        continue;
      }
      if (payload.includes(value)) {
        return { key, value };
      }
    }
    return null;
  }

  // Handle Objects and Arrays recursively, preventing circular loops
  if (typeof payload === 'object') {
    if (visited.has(payload)) {
      return null;
    }
    visited.add(payload);

    if (Array.isArray(payload)) {
      for (const item of payload) {
        const found = scanForSecrets(item, secrets, visited);
        if (found) return found;
      }
    } else {
      for (const [k, v] of Object.entries(payload)) {
        // Also check keys just in case a key contains a secret value (unlikely but possible)
        const foundKey = scanForSecrets(k, secrets, visited);
        if (foundKey) return foundKey;

        const foundVal = scanForSecrets(v, secrets, visited);
        if (foundVal) return foundVal;
      }
    }
    return null;
  }

  // Fallback for numbers, booleans, symbols, functions
  const stringified = String(payload);
  for (const [key, value] of Object.entries(secrets)) {
    if (!isSecretValueValid(value)) {
      continue;
    }
    if (stringified.includes(value)) {
      return { key, value };
    }
  }

  return null;
}

/**
 * Recursively replaces occurrences of secret values in a payload with [REDACTED_KEY].
 * Returns a new object/array/string with redacted values.
 */
export function maskSecrets(
  payload: any,
  secrets: Record<string, string>,
  visited = new WeakMap<any, any>()
): any {
  if (payload === null || payload === undefined) {
    return payload;
  }

  // Handle Buffer
  if (typeof Buffer !== 'undefined' && Buffer.isBuffer(payload)) {
    try {
      const decoded = payload.toString('utf8');
      const masked = maskSecrets(decoded, secrets, visited);
      return Buffer.from(masked, 'utf8');
    } catch {
      return payload;
    }
  }

  // Handle String
  if (typeof payload === 'string') {
    let result = payload;
    for (const [key, value] of Object.entries(secrets)) {
      if (!isSecretValueValid(value)) {
        continue;
      }
      // Replace all occurrences of the secret value
      // Using split/join is a simple and reliable replaceAll implementation in older JS/TS versions too.
      result = result.split(value).join(`[REDACTED_${key}]`);
    }
    return result;
  }

  // Handle Objects and Arrays recursively
  if (typeof payload === 'object') {
    if (visited.has(payload)) {
      return visited.get(payload);
    }

    if (Array.isArray(payload)) {
      const copy: any[] = [];
      visited.set(payload, copy);
      for (let i = 0; i < payload.length; i++) {
        copy.push(maskSecrets(payload[i], secrets, visited));
      }
      return copy;
    } else {
      // Check if it's a plain object or something else (like Error, Date, etc.)
      const proto = Object.getPrototypeOf(payload);
      if (proto === null || proto === Object.prototype) {
        const copy: Record<string, any> = {};
        visited.set(payload, copy);
        for (const [k, v] of Object.entries(payload)) {
          const maskedKey = maskSecrets(k, secrets, visited);
          copy[maskedKey] = maskSecrets(v, secrets, visited);
        }
        return copy;
      } else if (payload instanceof Error) {
        // Create a new error with masked message and stack trace
        const maskedMessage = maskSecrets(payload.message, secrets, visited);
        const err = new (payload.constructor as any)(maskedMessage);
        if (payload.stack) {
          err.stack = maskSecrets(payload.stack, secrets, visited);
        }
        return err;
      }
      // For other object types, return them as is, or try stringifying if safe.
      // E.g. RegExp, Date, etc. we do not want to deeply copy/mangle.
      return payload;
    }
  }

  // Handle other primitive types
  const stringified = String(payload);
  let maskedStr = stringified;
  let didMask = false;
  for (const [key, value] of Object.entries(secrets)) {
    if (!isSecretValueValid(value)) {
      continue;
    }
    if (stringified.includes(value)) {
      maskedStr = maskedStr.split(value).join(`[REDACTED_${key}]`);
      didMask = true;
    }
  }
  return didMask ? maskedStr : payload;
}
