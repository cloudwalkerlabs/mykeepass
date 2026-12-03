# Brand

## Logo: the geometric acorn

A charcoal cap over a vermilion nut, on a paper tile. An acorn is something
small and valuable that you store away yourself, in a hard shell with a lid:
your own stash, kept offline-first by you rather than by a cloud company.

Sources live in `assets/icon/`; run `assets/generate_icons.sh` after changing
them and commit the rendered output.

| File | Use |
| --- | --- |
| `app_icon.svg` | Full drawing: app icons, window icon, website |
| `app_icon_small.svg` | Flat and slightly larger, for 32 px and below (tray, small app icons) |
| `tray_icon_template.svg` | Black silhouette for the macOS menu bar template |

## Colours

| Role | Light | Dark |
| --- | --- | --- |
| Window background | `#F5F1EA` paper | `#16181E` |
| Surface | `#FFFFFF` | `#1F2430` charcoal |
| Ink | `#1F2430` charcoal | `#EEEAE3` |
| Muted text | `#5D6370` | `#A3A8B4` |
| Line | `#E3DCD1` | `#343A48` |
| Accent (text, icons, borders) | `#B33D1B` vermilion | `#FF9471` |
| Accent tint (selection) | `#F7ECE4` | `#3A2620` |
| Danger | `#B3264A` crimson | `#F2899E` |

The logo's vermilion is `#E4572E`; the UI uses the deeper `#B33D1B` so text
and icons keep at least 4.5:1 contrast on light surfaces. Danger is crimson
rather than red so it stays distinct from the accent.

Official Slint buttons marked `primary` keep the operating system's accent
colour (Fluent blue where the OS provides none); Slint does not let the app
override it.
