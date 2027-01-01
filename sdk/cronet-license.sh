#!/bin/sh
# The notices of cronet, Chromium's network code, which prohod links for NaiveProxy and has to
# carry (svoboda/Makefile). podkop-engine writes them, from the sources of the library it links
# (scripts/cronet-license.py there): this turns its file into that of svoboda, whose program and
# name are others. svoboda/files/LICENSE.cronet is made by it and never written by hand: when go.mod goes
# to another release of podkop-engine, once more from the file of that release (sdk/check-engine.sh
# compares the two before a release of podkop is built):
#   sh sdk/cronet-license.sh < podkop-engine/openwrt/podkop-engine/files/LICENSE.cronet > svoboda/files/LICENSE.cronet
set -eu
exec sed -e '1s|^podkop-engine-full:|svoboda:|' \
	-e '3s|^/usr/bin/sing-box of this package |/usr/bin/svoboda of this package |'
