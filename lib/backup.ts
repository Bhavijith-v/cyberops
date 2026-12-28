// Backup & restore: every saved key goes into one JSON file you can keep in Files / iCloud.
import { notifyStorageChanged } from '@/lib/storage';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { File, Paths } from 'expo-file-system';
import * as Sharing from 'expo-sharing';

export const APP_ID = 'CyberOps';

export type Backup = { app: string; version: 1; exportedAt: string; data: Record<string, unknown> };

export async function createBackup(): Promise<Backup> {
  const keys = await AsyncStorage.getAllKeys();
  const pairs = await AsyncStorage.multiGet(keys);
  const data: Record<string, unknown> = {};
  for (const [k, v] of pairs) {
    if (v == null) continue;
    try {
      data[k] = JSON.parse(v);
    } catch {
      data[k] = v;
    }
  }
  return { app: APP_ID, version: 1, exportedAt: new Date().toISOString(), data };
}

const stamp = () => {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
};

/** Write the backup file and open the Share Sheet (Save to Files, AirDrop…). */
export async function shareBackup() {
  const b = await createBackup();
  const file = new File(Paths.cache, `${APP_ID}-backup-${stamp()}.json`);
  if (file.exists) file.delete();
  file.create();
  file.write(JSON.stringify(b));
  await Sharing.shareAsync(file.uri, { mimeType: 'application/json', UTI: 'public.json', dialogTitle: 'Save backup' });
  return Object.keys(b.data).length;
}

export function parseBackup(text: string): Backup {
  let obj: any;
  try {
    obj = JSON.parse(text.trim());
  } catch {
    throw new Error('This file is not a valid backup.');
  }
  if (obj?.app !== APP_ID || typeof obj.data !== 'object' || !obj.data) throw new Error(`This is not a ${APP_ID} backup.`);
  return obj as Backup;
}

/** Replace this device's data with the backup. */
export async function restoreBackup(b: Backup) {
  const old = await AsyncStorage.getAllKeys();
  const keys = Object.keys(b.data);
  const gone = old.filter((k) => !keys.includes(k));
  if (gone.length) await AsyncStorage.multiRemove(gone);
  await AsyncStorage.multiSet(keys.map((k) => [k, JSON.stringify(b.data[k])]));
  notifyStorageChanged([...new Set([...old, ...keys])]);
  return keys.length;
}
