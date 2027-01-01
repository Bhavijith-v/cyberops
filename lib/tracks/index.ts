import { E1, E2 } from './elec-e1';
import { E3, E4 } from './elec-e3';
import { E5, E6 } from './elec-e5';
import { E7, E8 } from './elec-e7';
import { E9, E10 } from './elec-e9';
import { E11, E12 } from './elec-e11';
import { M1 } from './mob-m1';
import { M2 } from './mob-m2';
import { M3 } from './mob-m3';
import { M4 } from './mob-m4';
import { M5 } from './mob-m5';
import { M6 } from './mob-m6';
import { M7 } from './mob-m7';
import type { Item, Track } from './types';
import { W1 } from './web-w1';
import { W10 } from './web-w10';
import { W11 } from './web-w11';
import { W12 } from './web-w12';
import { W2 } from './web-w2';
import { W3 } from './web-w3';
import { W4 } from './web-w4';
import { W5 } from './web-w5';
import { W6 } from './web-w6';
import { W7 } from './web-w7';
import { W8 } from './web-w8';
import { W9 } from './web-w9';

export * from './types';

export const TRACKS: Record<Track['id'], Track> = {
  web: {
    id: 'web', emoji: '🌐', title: 'Web App Pentest', kind: 'pentest',
    intro: 'Based on the OWASP Web Security Testing Guide. Each test case has steps, commands with output, a Burp request/response and free labs to practise.',
    labs: [
      { name: 'PortSwigger Web Security Academy', what: 'Free online labs for every topic here', how: 'portswigger.net/web-security → create a free account' },
      { name: 'OWASP Juice Shop', what: 'Modern vulnerable shop app (100+ challenges)', how: 'docker run -p 3000:3000 bkimminich/juice-shop' },
      { name: 'DVWA', what: 'Classic PHP app with low/medium/high levels', how: 'docker run -p 80:80 vulnerables/web-dvwa' },
      { name: 'OWASP crAPI', what: 'Vulnerable API (BOLA, mass assignment…)', how: 'github.com/OWASP/crAPI → docker compose up' },
    ],
    chapters: [W1, W2, W3, W4, W5, W6, W7, W8, W9, W10, W11, W12],
  },
  mobile: {
    id: 'mobile', emoji: '📱', title: 'Mobile App Pentest', kind: 'pentest',
    intro: 'Based on OWASP MASVS / MASTG. Android-first (emulator + Frida), with iOS notes. Burp, jadx, objection and MobSF.',
    labs: [
      { name: 'DIVA Android', what: 'Damn Insecure & Vulnerable App — storage, logging, IPC', how: 'github.com/payatu/diva-android → adb install' },
      { name: 'InsecureBankv2', what: 'Banking app with login, transfer, backend', how: 'github.com/dineshshetty/Android-InsecureBankv2' },
      { name: 'OWASP UnCrackable', what: 'Reverse engineering & root/Frida bypass', how: 'mas.owasp.org/crackmes' },
      { name: 'InsecureShop', what: 'Deep links, WebViews, exported components', how: 'github.com/hax0rgb/InsecureShop' },
    ],
    chapters: [M1, M2, M3, M4, M5, M6, M7],
  },
  elec: {
    id: 'elec', emoji: '⚡', title: 'Basic Electronics', kind: 'learn',
    intro: 'From volts and Ohm’s law to Arduino, buses and hardware hacking. Every lesson has a formula, a worked example, a circuit drawing and a hands-on experiment.',
    labs: [
      { name: 'Falstad circuit simulator', what: 'Free in-browser circuit simulation', how: 'falstad.com/circuit' },
      { name: 'Tinkercad Circuits', what: 'Virtual Arduino + breadboard', how: 'tinkercad.com → Circuits' },
      { name: 'Wokwi', what: 'Arduino / ESP32 simulator', how: 'wokwi.com' },
      { name: 'Starter kit', what: 'Arduino Uno, breadboard, LEDs, resistors, multimeter', how: 'Any “Arduino starter kit” + a basic multimeter' },
    ],
    chapters: [E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12],
  },
};

export const trackItems = (t: Track) => t.chapters.flatMap((c) => c.items);
export function findItem(id: string): { t: Track; ch: (typeof TRACKS)['web']['chapters'][number]; item: Item } | null {
  for (const t of Object.values(TRACKS))
    for (const ch of t.chapters) {
      const item = ch.items.find((i) => i.id === id);
      if (item) return { t, ch, item };
    }
  return null;
}
