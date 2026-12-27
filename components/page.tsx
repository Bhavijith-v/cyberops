import { Screen } from '@/components/kit';
import { Stack } from 'expo-router';
import * as React from 'react';

/** A pushed screen with a back button and a title. */
export function Page({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <>
      <Stack.Screen options={{ headerShown: true, title, headerBackTitle: 'Back', headerShadowVisible: false }} />
      <Screen>{children}</Screen>
    </>
  );
}
