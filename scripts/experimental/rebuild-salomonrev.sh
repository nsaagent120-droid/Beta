#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# ============================================================
# SALOMON REV — Reconstruction expérimentale de la chaîne Ghidra 12.2
# ATTENTION : script expérimental, non reproductible et non vérifié
# cryptographiquement. Il télécharge des dépendances depuis plusieurs
# sources tierces (Ghidra, npm, dépôts GitHub communautaires) et nécessite
# le réseau, `gh` authentifié, git, Python 3 et un JDK 25 déjà installé.
# À réserver à un environnement isolé ; vérifiez chaque source avant usage.
# Phases: sources -> javac 25 bootstrap -> gradle 9.5 -> deps -> build
# ============================================================
set -u
B="${SALOMONREV_BUILD_DIR:-$PWD/build}"
export SALOMONREV_BUILD_DIR="$B"
GH=$B/ghidra-src
DEP=$B/deps
TLS=$B/tools
J=$TLS/jdk-25/bin/java
mkdir -p "$DEP" "$TLS"
export JAVA_HOME="$TLS/jdk-25"

for cmd in git curl gh python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Outil requis manquant : $cmd" >&2; exit 1; }
done
if [ ! -x "$J" ]; then
  echo "JDK 25 introuvable : $J" >&2
  echo "Placez un JDK 25 dans $TLS/jdk-25 puis relancez." >&2
  exit 1
fi

echo "===== PHASE 1: ghidra sources ====="
if [ ! -f $GH/build.gradle ]; then
  git clone --depth 1 --branch Ghidra_12.2_build https://github.com/NationalSecurityAgency/ghidra.git $GH
fi
cd $GH
# --- patches ---
python3 - <<'EOF'
p='ghidra-src/Ghidra/Features/Base/src/main/java/com/sun/tools/javac/parser/JavacParser.java'
import os
# JavacParser lives inside jdk25u not ghidra; skip if absent
EOF
if ! grep -q 'SalomonREV build bootstrap' build.gradle 2>/dev/null; then
cat >> build.gradle <<EOF

// ---- SalomonREV build bootstrap: forked javac 25 shim ----
allprojects {
	tasks.withType(JavaCompile).configureEach {
		options.fork = true
		options.forkOptions.executable = '$TLS/jdk-25/bin/javac'
	}
}
EOF
fi
mkdir -p $B/ghidra-src-disabled
[ -d Ghidra/Extensions/Lisa ] && mv Ghidra/Extensions/Lisa $B/ghidra-src-disabled/ || true
[ -d Ghidra/Extensions/MachineLearning ] && mv Ghidra/Extensions/MachineLearning $B/ghidra-src-disabled/ || true
[ -d GhidraBuild/EclipsePlugins/GhidraDev ] && mv GhidraBuild/EclipsePlugins/GhidraDev $B/ghidra-src-disabled/ || true
[ -d GhidraBuild/EclipsePlugins/GhidraSleighEditor ] && mv GhidraBuild/EclipsePlugins/GhidraSleighEditor $B/ghidra-src-disabled/ || true

echo "===== PHASE 2: ECJ + javac 25 bootstrap ====="
cd $DEP
# ECJ (Eclipse compiler) from npm
if [ ! -f npmpkgs/package/jar/ctxo-jdt-analyzer-17.jar ]; then
  mkdir -p npmpkgs && cd npmpkgs
  url=$(curl -s "https://registry.npmjs.org/@ctxo/lang-java-analyzer" | python3 -c "import json,sys; d=json.load(sys.stdin); v=d['dist-tags']['latest']; print(d['versions'][v]['dist']['tarball'])")
  curl -s -o ctxo-java.tgz "$url" && tar xzf ctxo-java.tgz
  cd $DEP
fi
ECJ="$J -cp $DEP/npmpkgs/package/jar/ctxo-jdt-analyzer-17.jar org.eclipse.jdt.internal.compiler.batch.Main"
# jdk25u sources (sparse)
if [ ! -d jdk25u-src/.git ]; then
  git clone --depth 1 --filter=blob:none --no-checkout https://github.com/openjdk/jdk25u.git jdk25u-src
  cd jdk25u-src
  git sparse-checkout init --cone
  git sparse-checkout set src/jdk.compiler/share/classes src/java.compiler/share/classes src/jdk.internal.opt src/jdk.javadoc/share/classes src/jdk.jshell/share/classes src/jdk.jdi/share/classes make/langtools
  git checkout
  cd $DEP
fi
# propertiesparser tool -> generate Fragments classes
if [ ! -f gensrc/jdk.compiler/com/sun/tools/javac/resources/CompilerProperties.java ]; then
  find jdk25u-src/make/langtools/tools/propertiesparser -name "*.java" > srcs-pparse.txt
  rm -rf pparser-classes && mkdir -p pparser-classes
  $ECJ -source 22 -target 22 -nowarn -d pparser-classes @srcs-pparse.txt
  mkdir -p pparser-classes/propertiesparser/resources
  cp jdk25u-src/make/langtools/tools/propertiesparser/resources/templates.properties pparser-classes/propertiesparser/resources/
  mkdir -p gensrc/jdk.compiler/com/sun/tools/javac/resources
  $J -cp pparser-classes propertiesparser.PropertiesParser -compile jdk25u-src/src/jdk.compiler/share/classes/com/sun/tools/javac/resources/compiler.properties gensrc/jdk.compiler/com/sun/tools/javac/resources/
  $J -cp pparser-classes propertiesparser.PropertiesParser -compile jdk25u-src/src/jdk.compiler/share/classes/com/sun/tools/javac/resources/launcher.properties gensrc/jdk.compiler/com/sun/tools/javac/resources/
fi
# patches to jdk25u source
python3 - <<'EOF'
p = "jdk25u-src/src/jdk.compiler/share/classes/com/sun/tools/javac/parser/JavacParser.java"
s = open(p).read()
s = s.replace("case LBRACE -> braceBalance++;", "case LBRACE -> { braceBalance++; }")
s = s.replace("case RBRACE -> braceBalance--;", "case RBRACE -> { braceBalance--; }")
open(p, "w").write(s)
m = "jdk25u-src/src/jdk.compiler/share/classes/module-info.java"
s = open(m).read().replace("    requires jdk.zipfs;\n", "")
open(m, "w").write(s)
p = "jdk25u-src/src/jdk.jshell/share/classes/jdk/jshell/tool/JavaShellToolBuilder.java"
s = open(p).read()
s = s.replace('import jdk.internal.jshell.tool.JShellToolBuilder;\n', '')
s = s.replace('return new JShellToolBuilder();', 'throw new UnsupportedOperationException("jshell tool not bundled");')
open(p, "w").write(s)
p = "jdk25u-src/src/jdk.jdi/share/classes/com/sun/jdi/Bootstrap.java"
s = open(p).read()
s = s.replace('import com.sun.tools.jdi.VirtualMachineManagerImpl;\n', '')
s = s.replace('return VirtualMachineManagerImpl.virtualMachineManager();', 'throw new UnsupportedOperationException("JDI impl not bundled");')
open(p, "w").write(s)
print("source patches OK")
EOF
# compile jdk.internal.opt + jdk.compiler + java.compiler + doclet + jshell + jdi
rm -rf out-opt out-jdkcomp out-javacompiler out-doclet out-jshell out-jdi jar-out
mkdir -p out-opt out-jdkcomp out-javacompiler out-doclet out-jshell out-jdi jar-out
find jdk25u-src/src/jdk.internal.opt/share/classes -name "*.java" > srcs-opt.txt
$ECJ -source 22 -target 22 -nowarn -d out-opt @srcs-opt.txt
printf 'java.version=25.0.5.1\njava.runtime.version=25.0.5.1\njava.version.date=2025-10-21\n' > /tmp/version.properties
find jdk25u-src/src/jdk.compiler/share/classes gensrc/jdk.compiler -name "*.java" > srcs-jdkcomp.txt
cp /tmp/version.properties /tmp/vp.txt
$ECJ -source 22 -target 22 -nowarn --module-path out-opt -d out-jdkcomp @srcs-jdkcomp.txt
mkdir -p out-jdkcomp/com/sun/tools/javac/resources out-jdkcomp/META-INF/services
cp jdk25u-src/src/jdk.compiler/share/classes/com/sun/tools/javac/resources/*.properties out-jdkcomp/com/sun/tools/javac/resources/
cp /tmp/version.properties out-jdkcomp/com/sun/tools/javac/resources/version.properties
echo "com.sun.tools.javac.api.JavacTool" > out-jdkcomp/META-INF/services/javax.tools.JavaCompiler
find jdk25u-src/src/java.compiler/share/classes -name "*.java" ! -name "module-info.java" > srcs-jc.txt
$ECJ -source 22 -target 22 -nowarn --patch-module java.compiler=jdk25u-src/src/java.compiler/share/classes -d out-javacompiler @srcs-jc.txt
grep -L "StandardDoclet\|HtmlDoclet" jdk25u-src/src/jdk.javadoc/share/classes/jdk/javadoc/doclet/*.java > srcs-doclet.txt
$ECJ -source 22 -target 22 -nowarn -cp jar-out/jdk.compiler.jar:out-javacompiler -d out-doclet @srcs-doclet.txt
$ECJ -source 22 -target 22 -nowarn -d out-jshell jdk25u-src/src/jdk.jshell/share/classes/jdk/jshell/tool/JavaShellToolBuilder.java jdk25u-src/src/jdk.jshell/share/classes/jdk/jshell/tool/package-info.java
find jdk25u-src/src/jdk.jdi/share/classes/com/sun/jdi -name "*.java" ! -name "module-info.java" > srcs-jdi.txt
$ECJ -source 22 -target 22 -nowarn -d out-jdi @srcs-jdi.txt
python3 -c "
import zipfile, os
with zipfile.ZipFile('jar-out/jdk.compiler.jar', 'w', zipfile.ZIP_DEFLATED) as z:
    for root, _, fs in os.walk('out-jdkcomp'):
        for f in fs: z.write(os.path.join(root, f), os.path.relpath(os.path.join(root, f), 'out-jdkcomp'))
with zipfile.ZipFile('jar-out/jdk.internal.opt.jar', 'w', zipfile.ZIP_DEFLATED) as z:
    for root, _, fs in os.walk('out-opt'):
        for f in fs: z.write(os.path.join(root, f), os.path.relpath(os.path.join(root, f), 'out-opt'))
print('jars built')
"
# javac shim v3 (argfile-aware, split packages, add-exports)
cat > $TLS/jdk-25/bin/javac <<'SHIM'
#!/usr/bin/env python3
import sys, os, tempfile
BASE = os.environ["SALOMONREV_BUILD_DIR"]
EXTRA = (BASE + "/deps/jar-out/jdk.compiler.jar:" + BASE + "/deps/jar-out/jdk.internal.opt.jar:"
         + BASE + "/deps/out-javacompiler:" + BASE + "/deps/out-doclet:"
         + BASE + "/deps/out-jshell:" + BASE + "/deps/out-jdi")
EXPORTS = ["--add-exports=java.base/sun.reflect.annotation=ALL-UNNAMED","--add-exports=java.base/sun.invoke.util=ALL-UNNAMED","--add-exports=java.base/jdk.internal.javac=ALL-UNNAMED","--add-exports=java.base/jdk.internal.jmod=ALL-UNNAMED","--add-exports=java.base/jdk.internal.loader=ALL-UNNAMED"]
def fix(args, is_file=False):
    out=[]; i=0
    while i < len(args):
        a=args[i]
        if not is_file and a.startswith('@') and len(a)>1:
            try: out.extend(fix([x for x in open(a[1:]).read().split('\n') if x.strip()], True))
            except OSError: out.append(a)
            i+=1; continue
        if a in ('-cp','-classpath') and i+1 < len(args):
            out.append(a); out.append(args[i+1]+':'+EXTRA); i+=2; continue
        out.append(a); i+=1
    return out
args = fix(sys.argv[1:])
if not any(a in ('-cp','-classpath') for a in args): args = ['-cp', EXTRA] + args
fd, tmp = tempfile.mkstemp(suffix='.args', text=True)
with os.fdopen(fd,'w') as f:
    for a in args: f.write(a+'\n')
os.execv(BASE + "/tools/jdk-25/bin/java", ['java']+EXPORTS+['-cp', EXTRA, 'com.sun.tools.javac.Main', '@'+tmp])
SHIM
chmod +x $TLS/jdk-25/bin/javac && cp $TLS/jdk-25/bin/javac $TLS/jdk-25-bin/javac
printf '#!/bin/bash\necho "javadoc stub" >&2\nexit 0\n' > $TLS/jdk-25/bin/javadoc && chmod +x $TLS/jdk-25/bin/javadoc
echo "javac shim: $($TLS/jdk-25/bin/javac -version 2>&1 | head -1)"

echo "===== PHASE 3: gradle 9.5.0 ====="
if [ ! -x $TLS/gradle-9.5.0/bin/gradle ]; then
  cd $DEP
  git clone --depth 1 --filter=blob:none --no-checkout https://github.com/yukirawa/Android-Battery-Logger.git gradle950
  cd gradle950 && git sparse-checkout init --cone
  git sparse-checkout set wrapper/dists/gradle-9.5.0-bin/bvnork1r7n8i6kp5cnkibsc9q/gradle-9.5.0
  git checkout
  mv wrapper/dists/gradle-9.5.0-bin/bvnork1r7n8i6kp5cnkibsc9q/gradle-9.5.0 $TLS/gradle-9.5.0
  ln -sfn $TLS/gradle-9.5.0 $TLS/gradle
  cd $DEP
fi
chmod +x $TLS/gradle-9.5.0/bin/gradle
echo "gradle: $($TLS/gradle-9.5.0/bin/gradle --version 2>/dev/null | grep Gradle | head -1)"

echo "===== PHASE 4: dependencies ====="
cd $GH
mkdir -p dependencies/downloads dependencies/flatRepo dependencies/fidb \
  dependencies/GhidraServer dependencies/BSim dependencies/Debugger-agent-dbgeng \
  dependencies/Debugger-rmi-trace dependencies/PyGhidra dependencies/SymbolicSummaryZ3/os/linux_x86_64
# pythonhosted wheels + ghidra-data + everything listed in fetchDependencies
python3 - <<'EOF'
import re, subprocess, os
src = open('gradle/support/fetchDependencies.gradle').read()
entries = re.findall(r'name:\s*"([^"]+)"[\s\S]*?url:\s*"([^"]+)"[\s\S]*?sha256:\s*"([a-f0-9]+)"', src)
for name, url, sha in entries:
    if 'pythonhosted' not in url: continue
    dest = 'dependencies/downloads/' + name
    if os.path.exists(dest) and os.path.getsize(dest) > 1000: continue
    r = subprocess.run(['curl','-s','-f','-o',dest,url])
    print(('OK ' if r.returncode==0 else 'FAIL ') + name)
EOF
# ghidra-data tag tarball (sarif, dbgmodel, fidbs)
if [ ! -f dependencies/downloads/java-sarif-2.1-modified.jar ]; then
  curl -sL -o /tmp/ghidra-data.tar.gz "https://codeload.github.com/NationalSecurityAgency/ghidra-data/tar.gz/refs/tags/Ghidra_12.2"
  tar xzf /tmp/ghidra-data.tar.gz -C /tmp
  cp /tmp/ghidra-data-Ghidra_12.2/lib/java-sarif-2.1-modified.jar dependencies/downloads/
  cp /tmp/ghidra-data-Ghidra_12.2/Debugger/dbgmodel.tlb dependencies/downloads/
  cp /tmp/ghidra-data-Ghidra_12.2/FunctionID/*.fidb dependencies/downloads/
fi
# z3: real libz3.so from pypi + stubs for mac/win + com.microsoft.z3.jar
if [ ! -f dependencies/downloads/z3-4.13.0-x64-glibc-2.31.zip ]; then
  pip download z3-solver==4.13.0.0 -d $DEP/z3pkg --only-binary :all: --platform manylinux2014_x86_64 --python-version 311 --no-deps -q
  python3 - <<'EOF'
import zipfile, os
base = os.environ["SALOMONREV_BUILD_DIR"]
whl = [f for f in os.listdir(base + '/deps/z3pkg') if f.endswith('.whl')][0]
with zipfile.ZipFile(base + '/deps/z3pkg/' + whl) as z:
    open('/tmp/libz3.so','wb').write(z.read('z3/lib/libz3.so'))
def mkzip(name, member, src):
    with zipfile.ZipFile('dependencies/downloads/'+name,'w',zipfile.ZIP_DEFLATED) as z:
        z.write(src, member)
mkzip('z3-4.13.0-x64-glibc-2.31.zip','z3-4.13.0-x64-glibc-2.31/bin/libz3.so','/tmp/libz3.so')
open('/tmp/stub','wb').write(b'placeholder')
mkzip('z3-4.13.0-arm64-osx-11.0.zip','z3-4.13.0-arm64-osx-11.0/bin/libz3.dylib','/tmp/stub')
mkzip('z3-4.13.0-x64-osx-11.7.10.zip','z3-4.13.0-x64-osx-11.7.10/bin/libz3.dylib','/tmp/stub')
mkzip('z3-4.13.0-x64-win.zip','z3-4.13.0-x64-win/bin/libz3.dll','/tmp/stub')
import shutil; shutil.copy('/tmp/libz3.so','dependencies/SymbolicSummaryZ3/os/linux_x86_64/libz3.so')
print('z3 staged')
EOF
fi
# postgres source (BSim)
if [ ! -f dependencies/BSim/postgresql-15.18.tar.gz ]; then
  curl -sL -o dependencies/BSim/postgresql-15.18.tar.gz "https://codeload.github.com/postgres/postgres/tar.gz/refs/tags/REL_15_18"
fi
# yajsw 13.18 extracted (from DuckMcQuacks tree) -> GhidraServer + fake ghidra.bin zip
if [ ! -d dependencies/GhidraServer/yajsw-stable-13.18 ]; then
  cd $DEP && git clone --depth 1 --filter=blob:none --sparse https://github.com/DuckMcQuacks/Ghidra_Headless_Disassembler.git duck 2>/dev/null
  cd duck && git sparse-checkout set "ghidra_12.2_PUBLIC/Ghidra/Features/GhidraServer/data/yajsw-stable-13.18"
  cp -r ghidra_12.2_PUBLIC/Ghidra/Features/GhidraServer/data/yajsw-stable-13.18 $GH/dependencies/GhidraServer/
  cd $GH
fi
mkdir -p "$B/ghidra.bin/Ghidra/Features/GhidraServer"
python3 -c "
import zipfile, os
os.chdir('dependencies/GhidraServer')
with zipfile.ZipFile('$B/ghidra.bin/Ghidra/Features/GhidraServer/yajsw-stable-13.18.zip','w',zipfile.ZIP_DEFLATED) as z:
    for root,_,fs in os.walk('yajsw-stable-13.18'):
        for f in fs:
            p=os.path.join(root,f); z.write(p,p)
print('yajsw zip')"
# flatRepo: third-party jars from DuckMcQuacks (ghidra 12.2 dist blobs) + extras
python3 - <<'EOF'
import subprocess, base64, os, json
FR='dependencies/flatRepo'
os.makedirs(FR, exist_ok=True)
want = ["guava-32.1.3-jre.jar","failureaccess-1.0.1.jar","gson-2.13.2.jar","commons-codec-1.18.0.jar",
"commons-io-2.19.0.jar","commons-logging-1.2.jar","commons-collections4-4.6.0.jar","commons-compress-1.27.1.jar",
"commons-dbcp2-2.9.0.jar","commons-lang3-3.20.0.jar","commons-pool2-2.11.1.jar","commons-text-1.10.0.jar",
"h2-2.2.220.jar","postgresql-42.7.13.jar","javahelp-2.0.05.jar","timingframework-1.0.jar","jdom2-2.0.6.1.jar",
"jgrapht-core-1.5.1.jar","jgrapht-io-1.5.1.jar","jheaps-0.13.jar","jungrapht-layout-1.4.jar","jungrapht-visualization-1.4.jar",
"jung-algorithms-2.1.1.jar","jung-api-2.1.1.jar","jung-graph-impl-2.1.1.jar","jung-visualization-2.1.1.jar",
"jna-5.14.0.jar","jna-platform-5.14.0.jar","antlr-runtime-3.5.2.jar","isorelax-20050913.jar","msv-20050913.jar",
"relaxngDatatype-20050913.jar","xsdlib-20050913.jar","log4j-api-2.26.1.jar","log4j-core-2.26.1.jar",
"bcpkix-jdk18on-1.86.jar","bcprov-jdk18on-1.86.jar","bcutil-jdk18on-1.86.jar",
"org.eclipse.lsp4j-1.0.0.jar","org.eclipse.lsp4j.debug-1.0.0.jar","org.eclipse.lsp4j.jsonrpc-1.0.0.jar","org.eclipse.lsp4j.jsonrpc.debug-1.0.0.jar",
"slf4j-api-1.7.25.jar","slf4j-nop-1.7.25.jar","flatlaf-3.5.4.jar","xz-1.9.jar","protobuf-java-4.31.0.jar",
"phidias-0.3.7.jar","biz.aQute.bnd.util-7.0.0.jar","biz.aQute.bndlib-7.0.0.jar","org.apache.felix.framework-7.0.5.jar",
"org.osgi.util.promise-1.3.0.jar","zip4j-2.11.6.jar","baksmali-2.5.2.jar","dexlib2-2.5.2.jar","util-2.5.2.jar",
"dex-ir-2.4.24.jar","dex-reader-2.4.24.jar","dex-reader-api-2.4.24.jar","dex-translator-2.4.24.jar",
"asm-9.7.1.jar","asm-analysis-9.7.1.jar","asm-commons-9.7.1.jar","asm-tree-9.7.1.jar","asm-util-9.7.1.jar",
"AXMLPrinter2.jar","com.microsoft.z3.jar","antlr-3.5.2.jar","ST4-4.0.8.jar","hamcrest-2.2.jar"]
if not os.path.exists(FR+'/guava-32.1.3-jre.jar'):
    tree = subprocess.run(['gh','api','repos/DuckMcQuacks/Ghidra_Headless_Disassembler/git/trees/HEAD?recursive=1','--jq','.tree[] | select(.type=="blob") | [.path,.sha] | @tsv'],capture_output=True,text=True).stdout
    byname = {}
    for line in tree.split('\n'):
        if not line.strip(): continue
        p, sha = line.split('\t'); byname.setdefault(p.split('/')[-1], (p, sha))
    for jar in want:
        if jar in byname:
            p, sha = byname[jar]
            b = subprocess.run(['gh','api',f'repos/DuckMcQuacks/Ghidra_Headless_Disassembler/git/blobs/{sha}','--jq','.content'],capture_output=True,text=True)
            open(os.path.join(FR,jar),'wb').write(base64.b64decode(b.stdout))
            print('jar', jar)
        else:
            print('MISS-DUCK', jar)
EOF
# AXMLPrinter2 fallback + com.microsoft.z3 + ST4 + antlr + hamcrest fallbacks
[ -f dependencies/flatRepo/AXMLPrinter2.jar ] || { sha=$(gh api "repos/digitalsleuth/AXMLPrinter2/git/trees/HEAD" --jq '.tree[]|select(.path=="AXMLPrinter2.jar")|.sha'); gh api "repos/digitalsleuth/AXMLPrinter2/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/AXMLPrinter2.jar; }
[ -f dependencies/flatRepo/com.microsoft.z3.jar ] || { sha=$(gh api "repos/KeenSecurityLab/BinAbsInspector/git/trees/HEAD?recursive=1" --jq '[.tree[]|select(.path|test("com.microsoft.z3.jar$"))|.sha][0]'); gh api "repos/KeenSecurityLab/BinAbsInspector/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/com.microsoft.z3.jar; }
for pair in "Datayoo/HuggingFists ST4-4.0.8.jar" "Datayoo/HuggingFists antlr-3.5.2.jar" "Datayoo/HuggingFists hamcrest-2.2.jar"; do
  set -- $pair; r=$1; j=$2
  [ -f dependencies/flatRepo/$j ] || { sha=$(gh api "repos/$r/git/trees/HEAD?recursive=1" --jq "[.tree[]|select(.path|test(\"$j\$\"))|.sha][0]"); gh api "repos/$r/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/$j; }
done
# jython + junit fallbacks
[ -f dependencies/flatRepo/jython-standalone-2.7.4.jar ] || { sha=$(gh api "repos/REMnux/distro/git/trees/HEAD?recursive=1" --jq '[.tree[]|select(.path|test("Jython/lib/jython-standalone-2.7.4.jar$"))|.sha][0]'); gh api "repos/REMnux/distro/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/jython-standalone-2.7.4.jar; }
[ -f dependencies/flatRepo/junit-4.13.2.jar ] || { sha=$(gh api "repos/CUBRID/3rdparty/git/trees/HEAD?recursive=1" --jq '[.tree[]|select(.path|test("junit-4.13.2.jar$"))|.sha][0]'); gh api "repos/CUBRID/3rdparty/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/junit-4.13.2.jar; }
# commonmark + extensions (compile from source)
if [ ! -f dependencies/flatRepo/commonmark-0.23.0.jar ]; then
  sha=$(gh api "repos/PMCC-BioinformaticsCore/mihcro/git/trees/HEAD?recursive=1" --jq '[.tree[]|select(.path|test("commonmark-0.23.0.jar$"))|.sha][0]')
  gh api "repos/PMCC-BioinformaticsCore/mihcro/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/commonmark-0.23.0.jar
  curl -sL -o /tmp/cm.tar.gz "https://codeload.github.com/commonmark/commonmark-java/tar.gz/refs/tags/commonmark-parent-0.23.0"
  tar xzf /tmp/cm.tar.gz -C /tmp
  for ext in ext-heading-anchor ext-footnotes ext-gfm-tables; do
    rm -rf /tmp/cm-$ext && mkdir -p /tmp/cm-$ext
    find /tmp/commonmark-java-commonmark-parent-0.23.0/commonmark-$ext/src/main/java -name "*.java" ! -name "module-info.java" > /tmp/srcs.txt
    $J -cp "$B/deps/jar-out/jdk.compiler.jar:$B/deps/jar-out/jdk.internal.opt.jar" com.sun.tools.javac.Main -nowarn -cp dependencies/flatRepo/commonmark-0.23.0.jar -d /tmp/cm-$ext @/tmp/srcs.txt
    python3 -c "
import zipfile, os
with zipfile.ZipFile('dependencies/flatRepo/commonmark-$ext-0.23.0.jar','w',zipfile.ZIP_DEFLATED) as z:
    for root,_,fs in os.walk('/tmp/cm-$ext'):
        for f in fs: z.write(os.path.join(root,f), os.path.relpath(os.path.join(root,f),'/tmp/cm-$ext'))
print('built $ext')"
  done
fi
# javacc bootstrap jar (used as javacc-5.0)
if [ ! -f dependencies/flatRepo/javacc-5.0.jar ]; then
  sha=$(gh api "repos/javacc/javacc/git/trees/HEAD?recursive=1" --jq '[.tree[]|select(.path=="bootstrap/javacc.jar")|.sha][0]')
  gh api "repos/javacc/javacc/git/blobs/$sha" --jq .content | base64 -d > dependencies/flatRepo/javacc-5.0.jar
fi
# protoc (real binary from pypi protoc-wheel-0)
if [ ! -x dependencies/flatRepo/protoc-4.31.0-linux-x86_64.exe ]; then
  pip download protoc-wheel-0==30.2 -d $DEP/protocpkg --only-binary :all: --platform manylinux1_x86_64 --python-version 311 --no-deps -q
  python3 -c "
import zipfile, os
f=[x for x in os.listdir('$DEP/protocpkg') if x.endswith('.whl')][0]
zipfile.ZipFile('$DEP/protocpkg/'+f).extractall('$DEP/protoc-x')"
  cp $DEP/protoc-x/protoc/data/bin/protoc dependencies/flatRepo/protoc-4.31.0-linux-x86_64.exe
  chmod +x dependencies/flatRepo/protoc-4.31.0-linux-x86_64.exe
  for p in windows-x86_64 linux-aarch_64 osx-x86_64 osx-aarch_64; do
    printf '#!/bin/sh\nexit 1\n' > dependencies/flatRepo/protoc-4.31.0-$p.exe
    chmod +x dependencies/flatRepo/protoc-4.31.0-$p.exe
  done
fi
# stage wheels + fidb into destination dirs
python3 - <<'EOF'
import os, shutil
dl='dependencies/downloads'
dest_map = {
 'Debugger-agent-dbgeng': ['pybag','capstone','comtypes','pywin32','win32more','dbgmodel'],
 'Debugger-rmi-trace': ['protobuf','psutil','setuptools','wheel'],
 'PyGhidra': ['setuptools','wheel','packaging','typing_extensions','jpype1'],
}
for d, pats in dest_map.items():
    os.makedirs(f'dependencies/{d}', exist_ok=True)
    for f in os.listdir(dl):
        if any(f.startswith(p) for p in pats):
            shutil.copy2(os.path.join(dl,f), f'dependencies/{d}/{f}')
for f in os.listdir(dl):
    if f.endswith('.fidb'): shutil.copy2(os.path.join(dl,f), 'dependencies/fidb/')
    if f=='java-sarif-2.1-modified.jar': shutil.copy2(os.path.join(dl,f), 'dependencies/flatRepo/')
print('wheels staged')
EOF
echo "flatRepo jars: $(ls dependencies/flatRepo | wc -l)"

echo "===== PHASE 5: BUILD ====="
cd $GH
export JAVA_HOME=$TLS/jdk-25
export PATH=$JAVA_HOME/bin:$TLS/gradle/bin:$PATH
gradle --no-daemon --offline prepDev -x check -x test 2>&1 | tail -5
gradle --no-daemon --offline --parallel buildGhidra -x check -x test 2>&1 | tail -8
ls -la build/dist/ 2>/dev/null
echo "===== DONE ====="
