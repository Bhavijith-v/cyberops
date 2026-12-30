import { Empty, Hero, Screen } from '@/components/kit';
import { BotIcon } from 'lucide-react-native';

/** AI Pentest tab — placeholder, features coming. */
export default function AiPentest() {
  return (
    <Screen>
      <Hero eyebrow="AI Pentest" title="AI assistant" subtitle="Your AI helper for penetration testing." />
      <Empty icon={BotIcon} title="Coming soon" hint="Features for this tab will be added here." />
    </Screen>
  );
}
