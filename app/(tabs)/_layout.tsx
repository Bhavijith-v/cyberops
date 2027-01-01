import { BackupButton } from '@/components/backup-button';
import { useTabOptions } from '@/components/tab-options';
import { seedTjnull } from '@/lib/seed';
import { notifyStorageChanged } from '@/lib/storage';
import { Tabs } from 'expo-router';
import * as React from 'react';
import {
  BookOpenCheckIcon,
  BotIcon,
  BriefcaseIcon,
  GlobeIcon,
  SmartphoneIcon,
  ZapIcon,
  GraduationCapIcon,
  LayoutDashboardIcon,
  ServerIcon,
  TerminalIcon,
} from 'lucide-react-native';

export default function TabsLayout() {
  const options = useTabOptions();
  React.useEffect(() => {
    seedTjnull().then((added) => added && notifyStorageChanged(['boxes']));
  }, []);
  return (
    <Tabs screenOptions={options}>
      <Tabs.Screen
        name="index"
        options={{
          title: 'Dashboard',
          tabBarLabel: 'Home',
          headerTitle: 'CyberOps',
          headerRight: ({ tintColor }) => <BackupButton color={tintColor} />,
          tabBarIcon: ({ color }) => <LayoutDashboardIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="labs"
        options={{
          title: 'Labs',
          tabBarIcon: ({ color }) => <ServerIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="study"
        options={{
          title: 'Study',
          tabBarIcon: ({ color }) => <GraduationCapIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="method"
        options={{
          title: 'Method',
          tabBarIcon: ({ color }) => <BookOpenCheckIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="ai"
        options={{
          title: 'AI Pentest',
          tabBarLabel: 'AI',
          tabBarIcon: ({ color }) => <BotIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="web"
        options={{
          title: 'Web App Pentest',
          tabBarLabel: 'Web',
          tabBarIcon: ({ color }) => <GlobeIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="mobile"
        options={{
          title: 'Mobile App Pentest',
          tabBarLabel: 'Mobile',
          tabBarIcon: ({ color }) => <SmartphoneIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="elec"
        options={{
          title: 'Basic Electronics',
          tabBarLabel: 'Elec',
          tabBarIcon: ({ color }) => <ZapIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="interview"
        options={{
          title: 'Interview',
          tabBarIcon: ({ color }) => <BriefcaseIcon color={color} size={22} />,
        }}
      />
      <Tabs.Screen
        name="cheats"
        options={{
          title: 'Commands',
          tabBarLabel: 'Cmds',
          tabBarIcon: ({ color }) => <TerminalIcon color={color} size={22} />,
        }}
      />
    </Tabs>
  );
}
