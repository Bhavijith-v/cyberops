# CyberOps

Personal OSCP prep app, built with Expo. TJnull lab list, box write-ups, cheat sheets, flashcards and an exam mock in one place.

## Features

- TJnull lab list with progress per box
- Box pages and write-ups
- Pentest methodology and cheat sheets
- Flashcards and study plan
- OSCP exam mock with timer
- Search across everything

## Stack

Expo (Expo Router), React Native, TypeScript, NativeWind. Progress stays on the device (AsyncStorage).

## Run

```
npm install
npm run dev
```

Press `i` for iOS, `a` for Android or `w` for web.

## Layout

- `app/` screens (Home, Labs, Box, Method, Cheats, Study, Flashcards, Exam, Search)
- `components/` UI kit and shared widgets
- `lib/` TJnull list, write-ups, study data, storage and helpers
