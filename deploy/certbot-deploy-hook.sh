#!/bin/sh
# Gives ZOpenTracker a certificate that certbot has renewed. The tracker picks
# up the files within 15 seconds and needs no restart.
#
#   install -m 755 certbot-deploy-hook.sh \
#     /etc/letsencrypt/renewal-hooks/deploy/zopentracker
#
# Set the name, then run it once by hand for the first certificate:
#
#   RENEWED_LINEAGE=/etc/letsencrypt/live/tracker.example.com \
#     /etc/letsencrypt/renewal-hooks/deploy/zopentracker
set -eu

name=tracker.example.com
owner=zopentracker
data=/var/lib/zopentracker/tracker-data

# certbot runs this for every certificate it renews.
[ "${RENEWED_LINEAGE##*/}" = "$name" ] || exit 0

# The tracker's user can change everything in its directory, also into links to
# other files. So root only opens the new files, and that user writes them.
as_owner() {
    runuser -u "$owner" -- sh -ec "umask 077; cd \"\$1\"; $1" sh "$data"
}

# Complete files take the place of the old ones, so that the tracker never
# reads half of one. Between the two moves it sees a pair that does not match
# and keeps the old certificate.
as_owner 'mkdir -p tls; rm -f tls/*.new'
as_owner 'cat > tls/tracker-key.pem.new' < "$RENEWED_LINEAGE/privkey.pem"
as_owner 'cat > tls/tracker-chain.pem.new' < "$RENEWED_LINEAGE/fullchain.pem"
as_owner 'mv -f tls/tracker-key.pem.new tls/tracker-key.pem
    mv -f tls/tracker-chain.pem.new tls/tracker-chain.pem'
