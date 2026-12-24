# Battle.net Plugin for libpurple #

A work-in-progress plugin to login and send whispers to Battle.net v2 (a.k.a. Blizzard App) users.

This experimental port uses [openbnet](https://github.com/GloriousEggroll/openbnet/tree/e03c27a965aa87b94069caccdbd1ade84caccccd)
as a protocol reference. It adds TLS WebSockets (`v1.rpc.battle.net`), bindless
RPC, the v2 friends list, launcher sessions, whispers and typing events,
and basic online/away/busy presence. Login must provide a launcher game account.

Buddy avatars load automatically from the account's avatar presence field and
Blizzard's public CDN manifest. Images are cached by libpurple; changing or
clearing an avatar updates the buddy icon. No additional library is needed.

Live login and whispers have been confirmed working by the maintainer on
Windows Pidgin. The DLL also builds with MinGW 4.7.2 and GLib 2.28.8, and
the WebSocket fixture tests pass against that GLib runtime. Received friend invitations,
conversation history/read markers, and detailed in-game presence still need
migration. The WebSocket layer uses libpurple's TLS and account proxy settings.
It does not require libsoup or a newer GLib than the Windows Pidgin build uses.

This plugin is written by [Eion Robb](https://eion.robbmob.com/blog/) using protobufs from [the python-bnet repo](https://github.com/HearthSim/python-bnet).  GPLv3+ licensed.

## Login Tips ##
When you login from Pidgin, make sure you're already logged in to the https://battle.net/ website.  Your browser window should complain about "The webpage at http://localhost:0/?ST=... can't be reached" which is the correct response; you want to copy-paste the ST=... part of the URL into the Pidgin popup window.

If instead you see a broken login screen with a blue button that says "Log in to Blizzard" then open the developer tools (Ctrl+Shift+i) and run `document.getElementById('login-input-container').className = '' `

## Compiling ##
You'll need development packages for libpurple, glib and libprotobuf-c,
plus the protobuf-c compiler.

## Debian/Ubuntu ##
Run the following commands from a terminal

```
#!sh
sudo apt-get install libpurple-dev libglib2.0-dev libprotobuf-c-dev protobuf-c-compiler git make;
git clone https://github.com/EionRobb/purple-battlenet/ && cd purple-battlenet;
make && sudo make install
```

## Windows ##
The published DLL below does not include this experimental port.

Development builds of Windows dll's live at https://eion.robbmob.com/libbattlenet.dll (you'll also need [libprotobuf-c-1.dll](https://eion.robbmob.com/libprotobuf-c-1.dll) in your Pidgin folder)

## Protocol checks ##

Run `make check` with the build dependencies installed. It checks serialized
RPC headers, bindless connection requests, whispers and typing requests against
openbnet's wire layouts. It also checks the WebSocket upgrade and framing with
a simulated TLS stream. Neither test contacts Battle.net.

## Do you like this plugin? ##
[Send me $1](https://www.paypal.com/cgi-bin/webscr?cmd=_s-xclick&hosted_button_id=PZMBF2QVF69GA) to say thanks
