import { Badge, Chip, Empty, Grid, Panel, Row, Screen, SectionTitle } from '@/components/kit';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Text } from '@/components/ui/text';
import { type Box, LEVELS, OSES, PLATFORMS, type Status, STATUS } from '@/lib/data';
import { LEVEL_COLOR, OS_LOOK, STATUS_COLOR } from '@/lib/look';
import { uid, usePersistentState } from '@/lib/storage';
import { writeupFor } from '@/lib/writeups';
import { router } from 'expo-router';
import { PlusIcon, ServerIcon } from 'lucide-react-native';
import * as React from 'react';
import { ScrollView, View } from 'react-native';

export default function Labs() {
  const [boxes, setBoxes] = usePersistentState<Box[]>('boxes', []);
  const [name, setName] = React.useState('');
  const [platform, setPlatform] = React.useState(PLATFORMS[0]);
  const [os, setOs] = React.useState<Box['os']>('Linux');
  const [level, setLevel] = React.useState<NonNullable<Box['difficulty']>>('Easy');
  const [filter, setFilter] = React.useState<Status | 'all'>('all');
  const [adding, setAdding] = React.useState(false);
  const [plat, setPlat] = React.useState('All');
  const [q, setQ] = React.useState('');
  const [notesOnly, setNotesOnly] = React.useState(false);

  function add() {
    const n = name.trim();
    if (!n) return;
    setBoxes((prev) => [
      {
        id: uid(),
        name: n,
        platform,
        os,
        difficulty: level,
        status: 'todo',
        notes: {},
        createdAt: Date.now(),
      },
      ...prev,
    ]);
    setName('');
    setAdding(false);
  }

  const query = q.trim().toLowerCase();
  const shown = boxes
    .filter(
      (b) =>
        (filter === 'all' || b.status === filter) &&
        (plat === 'All' || b.platform === plat) &&
        (!query || b.name.toLowerCase().includes(query)) &&
        (!notesOnly || !!writeupFor(b))
    )
    .sort(
      (a, b) =>
        ({ active: 0, todo: 1, owned: 2 })[a.status] - { active: 0, todo: 1, owned: 2 }[b.status] ||
        a.createdAt - b.createdAt
    );
  const platforms = ['All', ...PLATFORMS.filter((p) => boxes.some((b) => b.platform === p))];
  return (
    <Screen>
      {adding ? (
        <Panel>
          <Text className="text-base font-bold">New machine</Text>
          <Input
            placeholder="Machine name, e.g. Lame"
            value={name}
            onChangeText={setName}
            onSubmitEditing={add}
            returnKeyType="done"
            autoFocus
          />
          <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Platform
          </Text>
          <View className="flex-row flex-wrap gap-2">
            {PLATFORMS.map((p) => (
              <Chip key={p} label={p} active={platform === p} onPress={() => setPlatform(p)} />
            ))}
          </View>
          <Text className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            Type & difficulty
          </Text>
          <View className="flex-row flex-wrap gap-2">
            {OSES.map((o) => (
              <Chip key={o} label={o} active={os === o} onPress={() => setOs(o)} />
            ))}
            <View className="w-2" />
            {LEVELS.map((l) => (
              <Chip key={l} label={l} active={level === l} onPress={() => setLevel(l)} />
            ))}
          </View>
          <View className="flex-row gap-2">
            <Button variant="outline" className="flex-1" onPress={() => setAdding(false)}>
              <Text>Cancel</Text>
            </Button>
            <Button className="flex-[2]" onPress={add} disabled={!name.trim()}>
              <Text>Add machine</Text>
            </Button>
          </View>
        </Panel>
      ) : (
        <Button onPress={() => setAdding(true)} className="h-12 rounded-2xl">
          <PlusIcon color="#04110B" size={18} />
          <Text>Add a machine</Text>
        </Button>
      )}

      <ScrollView
        horizontal
        showsHorizontalScrollIndicator={false}
        contentContainerClassName="gap-2">
        <Chip
          label={`All · ${boxes.length}`}
          active={filter === 'all'}
          onPress={() => setFilter('all')}
        />
        {(Object.keys(STATUS) as Status[]).map((s) => (
          <Chip
            key={s}
            label={`${STATUS[s].label} · ${boxes.filter((b) => b.status === s).length}`}
            active={filter === s}
            onPress={() => setFilter(s)}
          />
        ))}
      </ScrollView>

      <ScrollView
        horizontal
        showsHorizontalScrollIndicator={false}
        contentContainerClassName="gap-2">
        <Chip
          label={`📖 Write-ups · ${boxes.filter((b) => writeupFor(b)).length}`}
          active={notesOnly}
          onPress={() => setNotesOnly((v) => !v)}
        />
        {platforms.map((p) => (
          <Chip
            key={p}
            label={
              p === 'All'
                ? 'All platforms'
                : `${p} · ${boxes.filter((b) => b.platform === p).length}`
            }
            active={plat === p}
            onPress={() => setPlat(p)}
          />
        ))}
      </ScrollView>
      <Input placeholder="Search machines…" value={q} onChangeText={setQ} autoCapitalize="none" />

      <SectionTitle
        right={<Text className="text-xs text-muted-foreground">{shown.length} shown</Text>}>
        Machines
      </SectionTitle>
      {shown.length === 0 && (
        <Empty
          icon={ServerIcon}
          title="Nothing here yet"
          hint="Add the machines you plan to do, then open one to take notes."
        />
      )}
      <Grid>
        {shown.map((b) => (
          <Row
            key={b.id}
            icon={OS_LOOK[b.os].icon}
            color={OS_LOOK[b.os].color}
            title={b.name}
            subtitle={`${b.platform} · ${b.os}${b.ip ? ` · ${b.ip}` : ''}${b.tj ? ' · TJnull' : ''}${writeupFor(b) ? ' · 📖' : ''}`}
            right={
              <View className="items-end gap-1">
                <Badge label={STATUS[b.status].label} color={STATUS_COLOR[b.status]} />
                {b.difficulty && <Badge label={b.difficulty} color={LEVEL_COLOR[b.difficulty]} />}
              </View>
            }
            onPress={() => router.push({ pathname: '/box/[id]', params: { id: b.id } })}
          />
        ))}
      </Grid>
    </Screen>
  );
}
