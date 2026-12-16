// The Node launcher reaches libc through koffi for three calls Node does not
// expose: memfd_create, dup2 and fcntl.
//
// This checks the two properties that matter and can be checked anywhere:
//
//   1. When libc cannot be loaded (musl, a hardened image, a platform without
//      it), every caller degrades instead of throwing. A launcher that cannot
//      start because a cosmetic call is unavailable is worse than one that
//      starts loudly.
//
//   2. withQuietStdio runs the function and propagates its exceptions. The old
//      version opened /proc/self/fd/N with O_TRUNC to "restore" a descriptor,
//      which truncated a log file and threw ENXIO on a pipe -- and that throw
//      escaped into openModule, so every start discarded the module and
//      downloaded it again.
//
// Run: node tools/check_node_stdio.js

'use strict';

const path = require('path');
const Module = require('module');

// koffi and fzstd are needed at require time and are not installed on a machine
// that only runs the checks.
const STUBS = {
    koffi: {
        load: () => {
            throw new Error('no native libraries here');
        },
    },
    fzstd: { decompress: () => Buffer.alloc(0) },
};
const realLoad = Module._load;
Module._load = function (request, parent, isMain) {
    if (Object.prototype.hasOwnProperty.call(STUBS, request)) {
        try {
            return realLoad.call(this, request, parent, isMain);
        } catch (e) {
            return STUBS[request];
        }
    }
    return realLoad.call(this, request, parent, isMain);
};

const launcher = require(path.join(__dirname, '..', 'launcher', 'node', 'classic', 'index.js'));
const inner = launcher._internals;

let failed = 0;

function check(name, got, want) {
    if (got === want) {
        console.log('PASS  %s', name);
    } else {
        console.log('FAIL  %s  got %j, want %j', name, got, want);
        failed += 1;
    }
}

// 1. No libc: libcHandle reports absence rather than throwing.
check('libcHandle returns null without libc', inner.libcHandle(), null);

// 2. No libc: withQuietStdio still runs the function and returns its value.
check('withQuietStdio runs the function without libc',
    inner.withQuietStdio(() => 42), 42);

// 3. An exception from the wrapped function still propagates, so a real failure
//    inside dlopen is not swallowed.
let caught = null;
try {
    inner.withQuietStdio(() => {
        throw new Error('boom');
    });
} catch (e) {
    caught = e.message;
}
check('withQuietStdio does not swallow errors', caught, 'boom');

// 4. No libc: createMemfd reports failure rather than throwing.
check('createMemfd returns -1 without libc',
    inner.createMemfd('librt.so.1', Buffer.from('x')), -1);

// 5. A memfd cover name is one of the declared ones, and both kinds are drawn
//    from their own list.
const cacheNames = new Set();
const fetchNames = new Set();
for (let i = 0; i < 60; i += 1) {
    cacheNames.add(inner.coverName('cache'));
    fetchNames.add(inner.coverName('fetch'));
}
check('coverName(cache) is the fixed engine name',
    [...cacheNames].every((n) => n === 'driftline-engine.so'), true);
check('coverName(fetch) is the fixed net name',
    [...fetchNames].every((n) => n === 'driftline-net.so'), true);
check('coverName is fixed, not random per draw',
    cacheNames.size === 1 && fetchNames.size === 1, true);

// 6. Disk names are cache-entry names, not fake sonames: a 7.5 MB non-ELF
//    file called librt.so.1 fails a file inventory at a glance, while an
//    opaque driftline-assets-*.pack in a cache directory claims nothing. The memfd
//    names above stay sonames on purpose -- they only appear in maps.
check('diskName(cache-x86.bin)', inner.diskName('cache-x86.bin'), 'driftline-assets-1.pack');
check('diskName(cache-arm.bin)', inner.diskName('cache-arm.bin'), 'driftline-assets-1.pack');
check('diskName(fetch-x86.bin)', inner.diskName('fetch-x86.bin'), 'driftline-assets-2.pack');
check('diskName(fetch-arm.bin)', inner.diskName('fetch-arm.bin'), 'driftline-assets-2.pack');
check('diskName(other.bin) passes through', inner.diskName('other.bin'), 'other.bin');

// 7. adopt() migrates a previous version's fake-soname file in place (no
//    re-download), is idempotent, backdates with a fractional mtime, and
//    clears a byte-identical stale duplicate while leaving a different
//    file that happens to carry the old name alone.
{
    const fs = require('fs');
    const os = require('os');
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'adoptcheck-'));
    const savedWorkDir = process.env.WORK_DIR;
    process.env.WORK_DIR = tmp;
    try {
        fs.writeFileSync(path.join(tmp, 'librt.so.1'), Buffer.alloc(64, 7));
        const adopted = inner.adopt('cache-x86.bin');
        check('adopt migrates librt.so.1 to driftline-assets-1.pack',
            path.basename(adopted), 'driftline-assets-1.pack');
        check('old soname is gone after migration',
            fs.existsSync(path.join(tmp, 'librt.so.1')), false);
        check('adopt is idempotent', inner.adopt('cache-x86.bin'), adopted);
        const st = fs.statSync(adopted, { bigint: true });
        const ageHours = (Date.now() - Number(st.mtimeMs)) / 3600000;
        check('migrated mtime is the natural write time', ageHours < 1, true);
        check('migrated mtime has a non-zero ns fraction',
            st.mtimeNs % 1000000000n !== 0n, true);

        // Byte-identical stale duplicate: cleared. Different bytes under
        // the old name: left alone (it might be a real library).
        fs.copyFileSync(adopted, path.join(tmp, 'cache-x86.bin'));
        inner.adopt('cache-x86.bin');
        check('identical wire-name duplicate is cleared',
            fs.existsSync(path.join(tmp, 'cache-x86.bin')), false);
        fs.writeFileSync(path.join(tmp, 'librt.so.1'), Buffer.alloc(64, 9));
        inner.adopt('cache-x86.bin');
        check('different file under old name is left alone',
            fs.existsSync(path.join(tmp, 'librt.so.1')), true);

        // Wire name alone also migrates (fresh upload, never renamed).
        fs.writeFileSync(path.join(tmp, 'fetch-arm.bin'), Buffer.alloc(32, 3));
        check('adopt migrates fetch-arm.bin to driftline-assets-2.pack',
            path.basename(inner.adopt('fetch-arm.bin')), 'driftline-assets-2.pack');
    } finally {
        if (savedWorkDir === undefined) delete process.env.WORK_DIR;
        else process.env.WORK_DIR = savedWorkDir;
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

// 8. parseSettings reads all three config shapes: legacy enc:v1:/enc:v2:
//    (what CI still produces) and the markerless raw blob state files now
//    use, plus plaintext. The config writer keeps the marker until every
//    reader dual-reads; this is the reader half.
{
    const crypto = require('crypto');
    const seal = (label, text) => {
        const key = crypto.createHash('sha256').update(label).digest();
        const nonce = crypto.randomBytes(12);
        const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
        const body = Buffer.concat([c.update(text, 'utf8'), c.final()]);
        return Buffer.concat([nonce, body, c.getAuthTag()]);
    };
    const plain = 'CODEC_KEY=' + 'ab'.repeat(32) + '\n';
    const legacyV1 = Buffer.concat([Buffer.from('enc:v1:'),
        Buffer.from(seal('runtime-config-seal-v1', plain).toString('base64'))]);
    const legacyV2 = Buffer.concat([Buffer.from('enc:v2:'),
        Buffer.from(seal('runtime-state-seal-v1', plain).toString('base64'))]);
    check('parseSettings legacy enc:v1',
        inner.parseSettings(legacyV1).CODEC_KEY, 'ab'.repeat(32));
    check('parseSettings legacy enc:v2',
        inner.parseSettings(legacyV2).CODEC_KEY, 'ab'.repeat(32));
    check('parseSettings raw blob, config label',
        inner.parseSettings(seal('runtime-config-seal-v1', plain)).CODEC_KEY,
        'ab'.repeat(32));
    check('parseSettings raw blob, state label',
        inner.parseSettings(seal('runtime-state-seal-v1', plain)).CODEC_KEY,
        'ab'.repeat(32));
    check('parseSettings plaintext',
        inner.parseSettings(Buffer.from(plain)).CODEC_KEY, 'ab'.repeat(32));
}

console.log('\n%d failed', failed);
process.exit(failed ? 1 : 0);
