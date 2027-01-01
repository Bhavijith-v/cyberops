/** Attach screenshots / files as evidence to an AI pentest control. Files are copied into the app's documents folder. */
import * as DocumentPicker from 'expo-document-picker';
import { Directory, File, Paths } from 'expo-file-system';
import * as ImagePicker from 'expo-image-picker';
import { Platform } from 'react-native';
import type { Evidence } from './ai-checklist';

function keep(uri: string, name: string, id: string): string {
  if (Platform.OS === 'web') return uri;
  const dir = new Directory(Paths.document, 'evidence');
  if (!dir.exists) dir.create();
  const safe = `${id}-${Date.now()}-${name.replace(/[^\w.-]+/g, '_')}`;
  const dest = new File(dir, safe);
  new File(uri).copy(dest);
  return dest.uri;
}

export async function pickPhoto(id: string): Promise<Evidence | null> {
  const res = await ImagePicker.launchImageLibraryAsync({ mediaTypes: ['images'], quality: 0.7 });
  if (res.canceled || !res.assets?.[0]) return null;
  const a = res.assets[0];
  const name = a.fileName || `screenshot-${Date.now()}.jpg`;
  return { uri: keep(a.uri, name, id), name, kind: 'image', at: new Date().toISOString() };
}

export async function pickFile(id: string): Promise<Evidence | null> {
  const res = await DocumentPicker.getDocumentAsync({ copyToCacheDirectory: true });
  if (res.canceled || !res.assets?.[0]) return null;
  const a = res.assets[0];
  const img = /^image\//.test(a.mimeType ?? '') || /\.(png|jpe?g|gif|heic|webp)$/i.test(a.name);
  return { uri: keep(a.uri, a.name, id), name: a.name, kind: img ? 'image' : 'file', at: new Date().toISOString() };
}

export function dropFile(e: Evidence) {
  if (Platform.OS === 'web') return;
  try {
    const f = new File(e.uri);
    if (f.exists) f.delete();
  } catch {}
}

/** Read an image as a data: URL for embedding in the HTML report (phone only). */
export async function dataUrl(e: Evidence): Promise<string | undefined> {
  if (e.kind !== 'image') return undefined;
  if (Platform.OS === 'web') return e.uri;
  try {
    const b64 = await new File(e.uri).base64();
    const ext = (e.name.split('.').pop() || 'jpeg').toLowerCase();
    return `data:image/${ext === 'jpg' ? 'jpeg' : ext};base64,${b64}`;
  } catch {
    return undefined;
  }
}
