#!/bin/sh
rm -r licenses
set -e
mkdir -p licenses/xmjl.nl/ysco
cp LICENSE licenses/xmjl.nl/ysco
for p in $(cd vendor && find . -iname '*license*' -or -iname '*licence*' -or -iname '*notice*' -or -iname '*patent*'); do
	(set +e; mkdir -p $(dirname licenses/$p))
	cp vendor/$p licenses/$p
done
