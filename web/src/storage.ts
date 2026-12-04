// SPDX-License-Identifier: AGPL-3.0-only
import type { PersistedSnapshot } from './types.ts';

const PROFILE_SUFFIX = (() => {
  try {
    const p = new URLSearchParams(window.location.search).get('profile') || 'default';
    return p.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24) || 'default';
  } catch {
    return 'default';
  }
})();

const DB_NAME = `saymore_store_v1_${PROFILE_SUFFIX}`;
const DB_VERSION = 1;

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      dbPromise = null;
      reject(new Error('IndexedDB open timeout'));
    }, 350);
    try {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('kv')) {
          db.createObjectStore('kv');
        }
        if (!db.objectStoreNames.contains('blobs')) {
          db.createObjectStore('blobs');
        }
      };
      req.onsuccess = () => {
        clearTimeout(timer);
        resolve(req.result);
      };
      req.onerror = () => {
        clearTimeout(timer);
        dbPromise = null;
        reject(req.error);
      };
      req.onblocked = () => {
        clearTimeout(timer);
        dbPromise = null;
        reject(new Error('IndexedDB blocked'));
      };
    } catch (err) {
      clearTimeout(timer);
      dbPromise = null;
      reject(err);
    }
  });
  return dbPromise;
}

export async function loadPersistedSnapshot(): Promise<PersistedSnapshot | null> {
  try {
    const db = await openDb();
    return await new Promise<PersistedSnapshot | null>((resolve) => {
      const tx = db.transaction('kv', 'readonly');
      const req = tx.objectStore('kv').get('snapshot');
      req.onsuccess = () => resolve((req.result as PersistedSnapshot) || null);
      req.onerror = () => resolve(null);
    });
  } catch {
    return null;
  }
}

export async function savePersistedSnapshot(snap: PersistedSnapshot): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve) => {
      const tx = db.transaction('kv', 'readwrite');
      tx.objectStore('kv').put(snap, 'snapshot');
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  } catch {
    // Ignore storage quota or private-mode restrictions gracefully
  }
}

export interface StoredBlobRecord {
  blobId: string;
  mimeType: string;
  name: string;
  bytes: Uint8Array;
}

export async function saveMediaBlob(rec: StoredBlobRecord): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve) => {
      const tx = db.transaction('blobs', 'readwrite');
      tx.objectStore('blobs').put(rec, rec.blobId);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  } catch {
    // Ignore quota failure
  }
}

export async function loadMediaBlob(blobId: string): Promise<StoredBlobRecord | null> {
  try {
    const db = await openDb();
    return await new Promise<StoredBlobRecord | null>((resolve) => {
      const tx = db.transaction('blobs', 'readonly');
      const req = tx.objectStore('blobs').get(blobId);
      req.onsuccess = () => resolve((req.result as StoredBlobRecord) || null);
      req.onerror = () => resolve(null);
    });
  } catch {
    return null;
  }
}
