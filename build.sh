#!/bin/bash
export PATH="$HOME/Android/jdk/bin:$PATH"
# YuCapture client build. Signing via env: KEYSTORE/KEY_ALIAS/STORE_PASS/KEY_PASS (your own keystore).
set -e
cd "$(dirname "$0")"
SDK=$HOME/Android/Sdk
BT=$SDK/build-tools/35.0.0
AJAR=$SDK/platforms/android-36/android.jar
VC=${1:-1}
mkdir -p out
# load signing env without echoing
: "${KEYSTORE:?set KEYSTORE to your keystore path}"
: "${KEY_ALIAS:?set KEY_ALIAS}"
build_variant(){
  local variant=$1 pkg=$2 label=$3 outname=$4 icon=${5:-ic_launcher}
  rm -rf "out/$variant" && mkdir -p "out/$variant/classes" "out/$variant/dex"
  local devact=""
  if [ "$variant" = "dev" ]; then
    devact='<activity android:name="com.yuez.yucapture.SelfCheckActivity" android:exported="false"/>'
  fi
  sed -e "s/__PKG__/$pkg/g" -e "s/__VC__/$VC/g" -e "s/__LABEL__/$label/g" -e "s/__ICON__/$icon/g" \
      -e "s|__DEV_ACTIVITY__|$devact|" AndroidManifest.xml.tmpl > "out/$variant/AndroidManifest.xml"
  $BT/aapt2 compile --dir res -o "out/$variant/res.zip"
  $BT/aapt2 link -o "out/$variant/base.apk" -I "$AJAR" \
      --manifest "out/$variant/AndroidManifest.xml" "out/$variant/res.zip"
  local srcs
  srcs=$(find src -name '*.java')
  if [ "$variant" = "dev" ]; then srcs="$srcs $(find src-dev -name '*.java')"; fi
  javac -encoding UTF-8 --release 8 -cp "$AJAR:libs/bcprov.jar:libs/bcpkix.jar:libs/bcutil.jar" \
      -d "out/$variant/classes" $srcs
  # dex app classes; BC jars pre-dexed once and cached as classes2.dex
  if [ ! -f out/bc-dex/classes.dex ]; then
    mkdir -p out/bc-dex
    $BT/d8 --lib "$AJAR" --min-api 29 --output out/bc-dex \
        libs/bcprov.jar libs/bcpkix.jar libs/bcutil.jar
  fi
  $BT/d8 --lib "$AJAR" --min-api 29 --output "out/$variant/dex" \
      $(find "out/$variant/classes" -name '*.class')
  cp out/bc-dex/classes.dex "out/$variant/dex/classes2.dex"
  cp "out/$variant/base.apk" "out/$variant/unsigned.apk"
  (cd "out/$variant/dex" && zip -q ../unsigned.apk classes*.dex)
  $BT/zipalign -f 4 "out/$variant/unsigned.apk" "out/$variant/aligned.apk"
  $BT/apksigner sign --ks "$KEYSTORE" --ks-key-alias "$KEY_ALIAS" \
      --ks-pass "pass:$STORE_PASS" --key-pass "pass:$KEY_PASS" \
      --out "out/$outname" "out/$variant/aligned.apk"
  $BT/apksigner verify --print-certs "out/$outname" | head -3
  echo "BUILT $outname $(stat -c%s "out/$outname") bytes vc=$VC"
}
build_variant client com.yuez.yucapture YuCapture YuCapture-v0.1.0.apk
echo BUILD_OK
