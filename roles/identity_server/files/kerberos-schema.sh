#!/bin/sh
# Convert MIT krb5's cn=config LDIF schema to slapd.conf format.
# Usage: kerberos-schema.sh <kerberos.openldap.ldif> <kerberos.schema>
# Prints "changed" or "unchanged". Shared by the identity_server role and
# the server image build.
set -eu
src=$1 dst=$2
awk '/^ /{ l = l substr($0, 2); next } { if (l != "") print l; l = $0 } END { print l }' "$src" \
  | sed -n -E \
      -e 's/^olcAttributeTypes: *(\{[0-9]+\})?/attributetype /p' \
      -e 's/^olcObjectClasses: *(\{[0-9]+\})?/objectclass /p' \
  > "$dst.new"
if [ -f "$dst" ] && cmp -s "$dst.new" "$dst"; then
  rm "$dst.new"; echo unchanged
else
  mv "$dst.new" "$dst"; echo changed
fi
