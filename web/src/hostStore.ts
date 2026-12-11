const DB_NAME = 'octovault_host_db';
const DB_VERSION = 1;
const STORE_NAME = 'chunks';

interface ChunkRecord {
  key: string; // `${fileId}:${chunkIndex}`
  fileId: string;
  chunkIndex: number;
  data: ArrayBuffer;
}

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        const store = db.createObjectStore(STORE_NAME, { keyPath: 'key' });
        store.createIndex('by_file', 'fileId', { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => {
      dbPromise = null;
      reject(req.error);
    };
  });
  return dbPromise;
}

export async function saveHostChunk(
  fileId: string,
  chunkIndex: number,
  data: ArrayBuffer,
): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const rec: ChunkRecord = {
      key: `${fileId}:${chunkIndex}`,
      fileId,
      chunkIndex,
      data,
    };
    store.put(rec);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function getHostFileChunks(fileId: string): Promise<ArrayBuffer[]> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const index = tx.objectStore(STORE_NAME).index('by_file');
    const req = index.getAll(IDBKeyRange.only(fileId));
    req.onsuccess = () => {
      const records = (req.result as ChunkRecord[]).sort((a, b) => a.chunkIndex - b.chunkIndex);
      resolve(records.map((r) => r.data));
    };
    req.onerror = () => reject(req.error);
  });
}

export async function getHostChunk(
  fileId: string,
  chunkIndex: number,
): Promise<ArrayBuffer | null> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).get(`${fileId}:${chunkIndex}`);
    req.onsuccess = () => {
      const rec = req.result as ChunkRecord | undefined;
      resolve(rec ? rec.data : null);
    };
    req.onerror = () => reject(req.error);
  });
}

export async function getHostStorageStats(): Promise<{
  usedBytes: number;
  files: { fileId: string; chunks: number; bytes: number }[];
}> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).getAll();
    req.onsuccess = () => {
      const records = req.result as ChunkRecord[];
      let usedBytes = 0;
      const byFile = new Map<string, { chunks: number; bytes: number }>();
      for (const r of records) {
        const len = r.data.byteLength;
        usedBytes += len;
        const cur = byFile.get(r.fileId) || { chunks: 0, bytes: 0 };
        cur.chunks += 1;
        cur.bytes += len;
        byFile.set(r.fileId, cur);
      }
      resolve({
        usedBytes,
        files: Array.from(byFile.entries()).map(([fileId, s]) => ({
          fileId,
          chunks: s.chunks,
          bytes: s.bytes,
        })),
      });
    };
    req.onerror = () => reject(req.error);
  });
}

export async function deleteHostFile(fileId: string): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const index = store.index('by_file');
    const req = index.getAllKeys(IDBKeyRange.only(fileId));
    req.onsuccess = () => {
      for (const key of req.result) {
        store.delete(key);
      }
    };
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}
