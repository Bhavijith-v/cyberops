/** Example output for each AI pentest command, keyed by `<control id>#<command index>`. */
import { P1 } from './p1';
import { P2 } from './p2';
import { P3 } from './p3';
import { P4 } from './p4';

export const CMD_OUT: Record<string, string> = { ...P1, ...P2, ...P3, ...P4 };
export const cmdOut = (id: string, i: number): string | undefined => CMD_OUT[`${id}#${i}`];
