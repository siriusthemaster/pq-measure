#!/bin/sh
# Builds an SLH-DSA-SHAKE corpus: 4 keys from fixed seeds x 8 messages per set,
# pure signing, empty context, deterministic. Every signature is verified by
# OpenSSL before it is kept. Throwaway test keys only, never used anywhere else.
# Usage: ./make_corpus.sh OUTDIR [sets...]
set -eu
OUT=$1; shift
SETS=${*:-"SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f"}
OPENSSL=${OPENSSL:-openssl}
$OPENSSL version
for S in $SETS; do
  case $S in *128*) N=16;; *192*) N=24;; *256*) N=32;; esac
  D=$OUT/$S; mkdir -p $D
  for i in 0 1 2 3; do
    SEED=$(printf 'ephemeral pq-measure keccakf1600 %s key%s' "$S" "$i" | $OPENSSL dgst -shake256 -xoflen $((3 * N)) -binary | xxd -p | tr -d '\n')
    $OPENSSL genpkey -algorithm $S -pkeyopt hexseed:$SEED -out $D/k$i.pem 2>/dev/null
    $OPENSSL pkey -in $D/k$i.pem -pubout -out $D/k$i.pub.pem
    $OPENSSL pkey -in $D/k$i.pem -pubout -outform DER | tail -c $((2 * N)) > $D/k$i.pk
    for j in 0 1 2 3 4 5 6 7; do
      printf 'pq-measure C-124 message %s %s %s' "$S" "$i" "$j" | $OPENSSL dgst -sha256 -binary > $D/k${i}_m$j.msg
      $OPENSSL pkeyutl -sign -rawin -inkey $D/k$i.pem -in $D/k${i}_m$j.msg -out $D/k${i}_m$j.sig -pkeyopt deterministic:1
      $OPENSSL pkeyutl -verify -rawin -pubin -inkey $D/k$i.pub.pem -in $D/k${i}_m$j.msg -sigfile $D/k${i}_m$j.sig >/dev/null
    done
    rm $D/k$i.pem
  done
  echo "$S: $(ls $D/*.sig | wc -l | tr -d ' ') signatures, verified by OpenSSL"
done
