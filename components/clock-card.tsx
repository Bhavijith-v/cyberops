// The Greatness-style day card: greeting, live clock, time left today and year progress.
import { Gradient } from '@/components/kit';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { ACCENT } from '@/lib/brand';
import { usePersistentState } from '@/lib/storage';
import * as React from 'react';
import { Pressable, View } from 'react-native';

const DAY_START = 6; // your day: 6 AM → midnight
const DAY_END = 24;
const pad = (n: number) => String(n).padStart(2, '0');
const greeting = (h: number) =>
  h < 5
    ? 'Still up'
    : h < 12
      ? 'Good morning'
      : h < 17
        ? 'Good afternoon'
        : h < 21
          ? 'Good evening'
          : 'Good night';

function useNow() {
  const [now, setNow] = React.useState(() => new Date());
  React.useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(t);
  }, []);
  return now;
}

export function ClockCard() {
  const now = useNow();
  const [name, setName] = usePersistentState('profile.name', '');
  const [editing, setEditing] = React.useState(false);

  const start = new Date(now);
  start.setHours(DAY_START, 0, 0, 0);
  const end = new Date(now);
  end.setHours(DAY_END, 0, 0, 0);
  const total = end.getTime() - start.getTime();
  const dayPct = (Math.min(Math.max(now.getTime() - start.getTime(), 0), total) / total) * 100;
  const leftMs = Math.max(end.getTime() - now.getTime(), 0);
  const yearStart = new Date(now.getFullYear(), 0, 1).getTime();
  const yearEnd = new Date(now.getFullYear() + 1, 0, 1).getTime();
  const yearPct = ((now.getTime() - yearStart) / (yearEnd - yearStart)) * 100;
  const daysLeftYear = Math.ceil((yearEnd - now.getTime()) / 86_400_000);
  const initials =
    name
      .split(' ')
      .filter(Boolean)
      .map((w) => w[0])
      .slice(0, 2)
      .join('')
      .toUpperCase() || '?';

  return (
    <View
      style={{
        borderRadius: 24,
        overflow: 'hidden',
        shadowColor: ACCENT,
        shadowOpacity: 0.3,
        shadowRadius: 16,
        shadowOffset: { width: 0, height: 8 },
        elevation: 6,
      }}>
      <Gradient />
      <View className="gap-5 p-5">
        <Pressable className="flex-row items-center gap-4" onPress={() => setEditing(true)}>
          <View
            className="size-14 items-center justify-center rounded-full"
            style={{
              backgroundColor: 'rgba(255,255,255,0.22)',
              borderWidth: 2,
              borderColor: 'rgba(255,255,255,0.4)',
            }}>
            <Text className="text-lg font-bold text-white">{initials}</Text>
          </View>
          <View className="flex-1">
            <Text className="text-sm text-white/80">{greeting(now.getHours())},</Text>
            {editing ? (
              <Input
                autoFocus
                className="h-9 rounded-lg border-white/40 bg-white/15 text-white"
                value={name}
                onChangeText={setName}
                onBlur={() => setEditing(false)}
                onSubmitEditing={() => setEditing(false)}
                placeholder="Your name"
              />
            ) : (
              <Text className="text-xl font-bold text-white" numberOfLines={1}>
                {name || 'Tap to add your name'}
              </Text>
            )}
            <Text className="text-xs text-white/75">
              {now.toLocaleDateString(undefined, {
                weekday: 'long',
                month: 'long',
                day: 'numeric',
              })}
            </Text>
          </View>
        </Pressable>

        <View className="flex-row items-end gap-1">
          <Text
            className="text-5xl font-extrabold text-white"
            style={{ fontVariant: ['tabular-nums'] }}>
            {((now.getHours() + 11) % 12) + 1}:{pad(now.getMinutes())}
          </Text>
          <Text
            className="mb-2 text-base font-semibold text-white/80"
            style={{ fontVariant: ['tabular-nums'] }}>
            :{pad(now.getSeconds())} {now.getHours() < 12 ? 'AM' : 'PM'}
          </Text>
        </View>

        <View className="gap-2">
          <View className="flex-row justify-between">
            <Text className="text-sm font-medium text-white">Time left today</Text>
            <Text className="text-sm font-semibold text-white">
              {Math.floor(leftMs / 3_600_000)}h {Math.floor((leftMs % 3_600_000) / 60_000)}m ·{' '}
              {Math.round(dayPct)}% gone
            </Text>
          </View>
          <Track pct={dayPct} h={10} />
        </View>
        <View className="gap-2">
          <View className="flex-row justify-between">
            <Text className="text-xs text-white/80">{now.getFullYear()} progress</Text>
            <Text className="text-xs text-white/80">
              {Math.floor(yearPct)}% · {daysLeftYear} days left
            </Text>
          </View>
          <Track pct={yearPct} h={6} soft />
        </View>
      </View>
    </View>
  );
}

function Track({ pct, h, soft }: { pct: number; h: number; soft?: boolean }) {
  return (
    <View
      style={{
        height: h,
        borderRadius: h,
        backgroundColor: 'rgba(255,255,255,0.25)',
        overflow: 'hidden',
      }}>
      <View
        style={{
          height: '100%',
          width: `${Math.max(0, Math.min(100, pct))}%`,
          borderRadius: h,
          backgroundColor: soft ? 'rgba(255,255,255,0.8)' : '#FFFFFF',
        }}
      />
    </View>
  );
}
