// The design system shared by every screen: hero, stat tiles, list rows, sections, chips, progress.
import { Text } from '@/components/ui/text';
import { ACCENT, GRADIENT } from '@/lib/brand';
import { cn } from '@/lib/utils';
import { useWide } from '@/components/responsive';
import type { LucideIcon } from 'lucide-react-native';
import * as React from 'react';
import { Pressable, ScrollView, StyleSheet, View, type ScrollViewProps } from 'react-native';
import Svg, { Circle, Defs, LinearGradient, Rect, Stop } from 'react-native-svg';

export function Screen({
  children,
  className,
  ...props
}: ScrollViewProps & { children: React.ReactNode; className?: string }) {
  const wide = useWide();
  return (
    <ScrollView
      className="flex-1 bg-background"
      contentContainerClassName={cn('gap-5 px-4 pb-16 pt-2', wide && 'gap-6 px-10 pt-4', className)}
      contentContainerStyle={
        wide ? { width: '100%', maxWidth: 1120, alignSelf: 'center' } : undefined
      }
      keyboardShouldPersistTaps="handled"
      {...props}>
      {children}
    </ScrollView>
  );
}

/** Gradient background with soft light circles, for hero cards. */
export function Gradient({
  colors = GRADIENT,
  radius = 24,
}: {
  colors?: readonly string[];
  radius?: number;
}) {
  const id = React.useId().replace(/[^a-zA-Z0-9]/g, '');
  return (
    <Svg
      style={[StyleSheet.absoluteFill, { borderRadius: radius }]}
      width="100%"
      height="100%"
      preserveAspectRatio="none"
      viewBox="0 0 100 100">
      <Defs>
        <LinearGradient id={`g${id}`} x1="0" y1="0" x2="1" y2="1">
          {colors.map((c, i) => (
            <Stop key={i} offset={String(i / Math.max(1, colors.length - 1))} stopColor={c} />
          ))}
        </LinearGradient>
      </Defs>
      <Rect x="0" y="0" width="100" height="100" fill={`url(#g${id})`} />
      <Circle cx="92" cy="8" r="34" fill="#FFFFFF" opacity={0.1} />
      <Circle cx="105" cy="70" r="26" fill="#FFFFFF" opacity={0.07} />
    </Svg>
  );
}

export function Hero({
  eyebrow,
  title,
  subtitle,
  children,
  right,
}: {
  eyebrow: string;
  title: React.ReactNode;
  subtitle?: string;
  children?: React.ReactNode;
  right?: React.ReactNode;
}) {
  return (
    <View
      style={{
        borderRadius: 24,
        overflow: 'hidden',
        shadowColor: ACCENT,
        shadowOpacity: 0.35,
        shadowRadius: 18,
        shadowOffset: { width: 0, height: 10 },
        elevation: 8,
      }}>
      <Gradient />
      <View className="gap-3 p-5">
        <View className="flex-row items-start justify-between">
          <Text className="text-[11px] font-bold uppercase tracking-[2.5px] text-white/80">
            {eyebrow}
          </Text>
          {right}
        </View>
        <View className="gap-1">
          {typeof title === 'string' ? (
            <Text className="text-4xl font-extrabold text-white">{title}</Text>
          ) : (
            title
          )}
          {subtitle && <Text className="text-sm leading-5 text-white/85">{subtitle}</Text>}
        </View>
        {children}
      </View>
    </View>
  );
}

/** Thin progress bar for use on a hero (white on colour). */
export function HeroBar({ pct }: { pct: number }) {
  return (
    <View
      className="h-2 overflow-hidden rounded-full"
      style={{ backgroundColor: 'rgba(255,255,255,0.25)' }}>
      <View className="h-full rounded-full bg-white" style={{ width: `${clamp(pct)}%` }} />
    </View>
  );
}

export function SectionTitle({
  children,
  right,
}: {
  children: React.ReactNode;
  right?: React.ReactNode;
}) {
  return (
    <View className="-mb-2 flex-row items-end justify-between px-1">
      <Text className="text-[17px] font-bold tracking-tight">{children}</Text>
      {right}
    </View>
  );
}

export function IconTile({
  icon: I,
  color = ACCENT,
  size = 40,
}: {
  icon: LucideIcon;
  color?: string;
  size?: number;
}) {
  return (
    <View
      style={{
        width: size,
        height: size,
        borderRadius: size * 0.3,
        backgroundColor: color + '1F',
        alignItems: 'center',
        justifyContent: 'center',
      }}>
      <I color={color} size={size * 0.5} strokeWidth={2.2} />
    </View>
  );
}

export function Stat({
  icon,
  label,
  value,
  color,
}: {
  icon?: LucideIcon;
  label: string;
  value: string | number;
  color?: string;
  tone?: 'primary';
}) {
  return (
    <View className="flex-1 gap-2.5 rounded-2xl border border-border bg-card p-3.5">
      {icon && <IconTile icon={icon} color={color} size={32} />}
      <View>
        <Text className="text-2xl font-extrabold tracking-tight">{value}</Text>
        <Text className="text-xs font-medium text-muted-foreground">{label}</Text>
      </View>
    </View>
  );
}

export function Panel({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <View className={cn('gap-3 rounded-2xl border border-border bg-card p-4', className)}>
      {children}
    </View>
  );
}

export function Row({
  icon,
  color,
  leading,
  title,
  subtitle,
  right,
  onPress,
  onLongPress,
  chevron,
}: {
  icon?: LucideIcon;
  color?: string;
  leading?: React.ReactNode;
  title: string;
  subtitle?: string;
  right?: React.ReactNode;
  onPress?: () => void;
  onLongPress?: () => void;
  chevron?: boolean;
}) {
  return (
    <Pressable
      onPress={onPress}
      onLongPress={onLongPress}
      disabled={!onPress && !onLongPress}
      className="flex-row items-center gap-3 rounded-2xl border border-border bg-card p-3 active:opacity-80">
      {leading ?? (icon && <IconTile icon={icon} color={color} />)}
      <View className="flex-1 gap-0.5">
        <Text className="font-semibold" numberOfLines={1}>
          {title}
        </Text>
        {!!subtitle && (
          <Text className="text-xs text-muted-foreground" numberOfLines={2}>
            {subtitle}
          </Text>
        )}
      </View>
      {right}
      {chevron && <Text className="text-lg text-muted-foreground">›</Text>}
    </Pressable>
  );
}

export function Chip({
  label,
  active,
  onPress,
  className,
}: {
  label: string;
  active?: boolean;
  onPress?: () => void;
  className?: string;
}) {
  return (
    <Pressable
      onPress={onPress}
      className={cn(
        'h-9 items-center justify-center rounded-full border px-3.5 active:opacity-70',
        active ? 'border-primary bg-primary' : 'border-border bg-card',
        className
      )}>
      <Text
        className={cn(
          'text-[13px] font-medium leading-[18px]',
          active ? 'text-primary-foreground' : 'text-foreground'
        )}>
        {label}
      </Text>
    </Pressable>
  );
}

export function Bar({ pct, className }: { pct: number; className?: string }) {
  return (
    <View className={cn('h-2 overflow-hidden rounded-full bg-muted', className)}>
      <View className="h-full rounded-full bg-primary" style={{ width: `${clamp(pct)}%` }} />
    </View>
  );
}

export function Badge({ label, color = ACCENT }: { label: string; color?: string }) {
  return (
    <View
      style={{
        backgroundColor: color + '22',
        borderRadius: 999,
        paddingHorizontal: 8,
        paddingVertical: 3,
      }}>
      <Text style={{ color, fontSize: 11, fontWeight: '700' }}>{label}</Text>
    </View>
  );
}

export function Empty({
  icon,
  emoji,
  title,
  hint,
}: {
  icon?: LucideIcon;
  emoji?: string;
  title: string;
  hint?: string;
}) {
  return (
    <View className="items-center gap-2 rounded-2xl border border-dashed border-border bg-card/50 px-6 py-9">
      {icon ? <IconTile icon={icon} size={52} /> : <Text className="text-4xl">{emoji}</Text>}
      <Text className="mt-1 font-semibold">{title}</Text>
      {hint && <Text className="text-center text-sm leading-5 text-muted-foreground">{hint}</Text>}
    </View>
  );
}

const clamp = (n: number) => Math.max(0, Math.min(100, n || 0));

/** Lays children out in columns on a wide screen (website view), one per row on a phone. */
export function Grid({
  children,
  cols = 2,
  gap = 12,
}: {
  children: React.ReactNode;
  cols?: 2 | 3;
  gap?: number;
}) {
  const wide = useWide();
  const items = React.Children.toArray(children).filter(Boolean);
  if (!wide) return <View style={{ gap }}>{items}</View>;
  return (
    <View style={{ flexDirection: 'row', flexWrap: 'wrap', gap }}>
      {items.map((c, i) => (
        <View
          key={i}
          style={{
            width: `calc(${100 / cols}% - ${(gap * (cols - 1)) / cols}px)` as any,
          }}>
          {c}
        </View>
      ))}
    </View>
  );
}
