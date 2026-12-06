// SPDX-License-Identifier: AGPL-3.0-only
// Module store/db — IndexedDB storage. Spec: opening distinguishes "empty" from "unreadable"
// (three attempts, then StorageUnavailable); stores kv, pools, contacts, convs, msgs (indexed by
// conv), blobs; `wipe` clears them all. Tests: browser tests (no IndexedDB in node).
// Local storage in IndexedDB. Opening distinguishes "empty" from "unreadable": an unreadable
// store must never be treated as a first run, which would create a new identity over the
// saved one.

const NAME = 'saymore';
const VERSION = 1;
export const STORES = ['kv', 'pools', 'contacts', 'convs', 'msgs', 'blobs'] as const;
export type StoreName = (typeof STORES)[number];

let db: IDBDatabase | null = null;

export class StorageUnavailable extends Error {}

export async function openDb(): Promise<void> {
  if (db) return;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      db = await new Promise<IDBDatabase>((resolve, reject) => {
        const req = indexedDB.open(NAME, VERSION);
        const timer = setTimeout(() => reject(new Error('timeout')), 10_000);
        req.onupgradeneeded = () => {
          const d = req.result;
          for (const s of STORES) {
            if (d.objectStoreNames.contains(s)) continue;
            const os = d.createObjectStore(s);
            if (s === 'msgs') os.createIndex('conv', 'conv');
          }
        };
        req.onsuccess = () => {
          clearTimeout(timer);
          resolve(req.result);
        };
        req.onerror = () => {
          clearTimeout(timer);
          reject(req.error);
        };
        req.onblocked = () => {
          clearTimeout(timer);
          reject(new Error('blocked by another tab'));
        };
      });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 300 * (attempt + 1)));
    }
  }
  throw new StorageUnavailable('This browser’s storage for saymore can’t be opened.');
}

function tx<T>(store: StoreName, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T> {
  if (!db) return Promise.reject(new StorageUnavailable('storage not open'));
  return new Promise<T>((resolve, reject) => {
    const t = db!.transaction(store, mode);
    const s = t.objectStore(store);
    const req = fn(s);
    t.oncomplete = () => resolve(req ? req.result : (undefined as T));
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

export const get = <T>(store: StoreName, key: string): Promise<T | undefined> => tx<T>(store, 'readonly', (s) => s.get(key) as IDBRequest<T>);
export const put = (store: StoreName, key: string, value: unknown): Promise<void> => tx<void>(store, 'readwrite', (s) => void s.put(value, key));
export const del = (store: StoreName, key: string): Promise<void> => tx<void>(store, 'readwrite', (s) => void s.delete(key));
export const all = <T>(store: StoreName): Promise<T[]> => tx<T[]>(store, 'readonly', (s) => s.getAll() as IDBRequest<T[]>);
export const keys = (store: StoreName): Promise<string[]> => tx<string[]>(store, 'readonly', (s) => s.getAllKeys() as IDBRequest<string[]>);
export const byIndex = <T>(store: StoreName, index: string, value: string): Promise<T[]> =>
  tx<T[]>(store, 'readonly', (s) => s.index(index).getAll(value) as IDBRequest<T[]>);

/// Asks the browser to keep saymore's storage when space runs low.
export async function requestPersistence(): Promise<boolean> {
  try {
    return (await navigator.storage?.persisted?.()) || (await navigator.storage?.persist?.()) || false;
  } catch {
    return false;
  }
}

/// Erases everything (remote wipe, D13, or the user leaving this device).
export async function wipe(): Promise<void> {
  for (const s of STORES) await tx<void>(s, 'readwrite', (os) => void os.clear());
}
