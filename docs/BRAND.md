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

Android uses an adaptive launcher icon drawn as vector drawables in
`mobile/android/app/src/main/res/drawable/ic_launcher_*.xml`: the paper tile
as the background, the acorn from `app_icon.svg` as the foreground and the
silhouette from `tray_icon_template.svg` as the monochrome layer for themed
icons. The script does not render them, so copy any change to those SVGs'
shapes into the drawables by hand.

## Colours

| Role | Light | Dark |
| --- | --- | --- |
| Window background | `#F5F1EA` paper | `#16181E` |
| Surface | `#FFFFFF` | `#1F2430` charcoal |
| Ink | `#1F2430` charcoal | `#EEEAE3` |
| Muted text | `#5D6370` | `#A3A8B4` |
| Line | `#E3DCD1` | `#343A48` |
| Accent (text, icons, borders) | `#405A84` slate | `#A9BCE0` |
| Accent tint (selection) | `#E9EDF4` | `#283247` |
| Danger | `#B3264A` crimson | `#F2899E` |

The UI accent is slate, a lighter blue drawn from the logo's charcoal cap. It
is calm, never reads as a warning, and sits well beside the OS-accent primary
buttons. Vermilion (`#E4572E`) is kept for the logo itself; reddish tints
in the UI read as errors, so only danger states use red (crimson). Accent text
and icons keep at least 5:1 contrast on every surface.

Official Slint buttons marked `primary` keep the operating system's accent
colour (Fluent blue where the OS provides none); Slint does not let the app
override it.


The shared vault screens use slate actions on desktop and Android. Mobile
actions provide a minimum 44 px touch target around the compact button face.
