// One repeating reminder (daily, or weekly on a chosen day), scheduled on this phone.
import * as Notifications from 'expo-notifications';
import { Platform } from 'react-native';

export type Reminder = { on: boolean; hour: number; minute: number; weekday?: number }; // weekday 1 = Sunday … 7 = Saturday

const ID = 'app-reminder';

Notifications.setNotificationHandler({
  handleNotification: async () => ({ shouldShowBanner: true, shouldShowList: true, shouldPlaySound: true, shouldSetBadge: false }),
});

async function permission() {
  if (Platform.OS === 'android')
    await Notifications.setNotificationChannelAsync('reminders', { name: 'Reminders', importance: Notifications.AndroidImportance.HIGH });
  const cur = await Notifications.getPermissionsAsync();
  if (cur.granted) return true;
  return (await Notifications.requestPermissionsAsync()).granted;
}

/** Replace the scheduled reminder with `r`. Returns false if notifications are not allowed. */
export async function applyReminder(r: Reminder, content: { title: string; body: string }) {
  await Notifications.cancelScheduledNotificationAsync(ID).catch(() => {});
  if (!r.on) return true;
  if (!(await permission())) return false;
  const trigger: Notifications.NotificationTriggerInput =
    r.weekday != null
      ? { type: Notifications.SchedulableTriggerInputTypes.WEEKLY, weekday: r.weekday, hour: r.hour, minute: r.minute, channelId: 'reminders' }
      : { type: Notifications.SchedulableTriggerInputTypes.DAILY, hour: r.hour, minute: r.minute, channelId: 'reminders' };
  await Notifications.scheduleNotificationAsync({ identifier: ID, content: { ...content, sound: true }, trigger });
  return true;
}
