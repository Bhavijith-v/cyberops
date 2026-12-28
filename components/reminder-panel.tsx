import { Chip, Panel, SectionTitle } from '@/components/kit';
import { Switch } from '@/components/ui/switch';
import { Text } from '@/components/ui/text';
import { applyReminder, type Reminder } from '@/lib/reminder';
import { usePersistentState } from '@/lib/storage';
import * as React from 'react';
import { Alert, View } from 'react-native';

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const HOURS = [6, 7, 8, 9, 12, 18, 20, 21, 22];
const fmt = (h: number) => `${h % 12 || 12} ${h < 12 ? 'am' : 'pm'}`;

/** On/off + time (and day, for weekly) for the app's reminder. Re-schedules on every change. */
export function ReminderPanel({
  title,
  body,
  hint,
  weekly,
  initial,
}: {
  title: string;
  body: string;
  hint: string;
  weekly?: boolean;
  initial: Reminder;
}) {
  const [r, setR, loaded] = usePersistentState<Reminder>('reminder', initial);

  React.useEffect(() => {
    if (!loaded) return;
    applyReminder(r, { title, body }).then((ok) => {
      if (!ok) {
        setR({ ...r, on: false });
        Alert.alert('Notifications are off', 'Allow notifications for this app in iPhone Settings to get reminders.');
      }
    });
  }, [loaded, r.on, r.hour, r.minute, r.weekday]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <SectionTitle>⏰ Reminder</SectionTitle>
      <Panel>
        <View className="flex-row items-center gap-3">
          <View className="flex-1">
            <Text className="font-semibold">{weekly ? 'Weekly reminder' : 'Daily reminder'}</Text>
            <Text className="text-xs text-muted-foreground">{hint}</Text>
          </View>
          <Switch checked={r.on} onCheckedChange={(on) => setR({ ...r, on })} />
        </View>
        {r.on && (
          <>
            {weekly && (
              <View className="flex-row flex-wrap gap-2">
                {DAYS.map((d, i) => (
                  <Chip key={d} label={d} active={r.weekday === i + 1} onPress={() => setR({ ...r, weekday: i + 1 })} />
                ))}
              </View>
            )}
            <View className="flex-row flex-wrap gap-2">
              {HOURS.map((h) => (
                <Chip key={h} label={fmt(h)} active={r.hour === h} onPress={() => setR({ ...r, hour: h, minute: 0 })} />
              ))}
            </View>
            <Text className="text-xs text-muted-foreground">
              🔔 {weekly ? `Every ${DAYS[(r.weekday ?? 1) - 1]}` : 'Every day'} at {fmt(r.hour)}
            </Text>
          </>
        )}
      </Panel>
    </>
  );
}
