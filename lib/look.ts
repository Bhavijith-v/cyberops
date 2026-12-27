import type { Box } from '@/lib/data';
import { CastleIcon, MonitorIcon, ServerIcon, type LucideIcon } from 'lucide-react-native';

export const OS_LOOK: Record<Box['os'], { icon: LucideIcon; color: string }> = {
  Linux: { icon: ServerIcon, color: '#F59E0B' },
  Windows: { icon: MonitorIcon, color: '#3B82F6' },
  AD: { icon: CastleIcon, color: '#A855F7' },
};
export const LEVEL_COLOR: Record<NonNullable<Box['difficulty']>, string> = {
  Easy: '#22C55E',
  Medium: '#F59E0B',
  Hard: '#EF4444',
};
export const STATUS_COLOR = { todo: '#94A3B8', active: '#F59E0B', owned: '#10B981' } as const;
