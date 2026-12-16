// Node 启动器的试加载：子进程崩了，主进程只收到退出码。
//
// c-shared 库在 dlopen() 里跑包初始化函数，机器执行不了某条指令时整个进程
// 直接消失。同样的调用放进子进程，父进程拿到 -SIGILL，跳过隧道继续启动核心。
//
// Run: node tools/check_node_probe.js
'use strict';

const path = require('path');
const Module = require('module');

// koffi / fzstd 在 require 时就要加载，而这台机器上没有。
const STUBS = {
    koffi: { load: () => { throw new Error('no native libraries here'); } },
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

let failed = 0;
function check(name, got, want) {
    if (got === want) {
        console.log('PASS  %s', name);
    } else {
        console.log('FAIL  %s  got %j, want %j', name, got, want);
        failed += 1;
    }
}

// 1. 默认什么都不做。
//
// 这个开关默认关着是有意的：真正的 SIGILL 来自编译期焊死的 AVX 指令，GODEBUG
// 管不到；而打开它会让本来有 AES-NI 的机器走软件加密，白白慢几倍。
delete process.env.GODEBUG;
delete process.env.CPU_COMPAT;
launcher.applyCpuCompat();
check('default leaves GODEBUG alone', process.env.GODEBUG, undefined);

// 2. CPU_COMPAT=1 才关掉快路径。
process.env.CPU_COMPAT = '1';
delete process.env.GODEBUG;
launcher.applyCpuCompat();
const gd = process.env.GODEBUG || '';
check('CPU_COMPAT=1 disables cpu.aes', gd.includes('cpu.aes=off'), true);
check('CPU_COMPAT=1 disables cpu.avx2', gd.includes('cpu.avx2=off'), true);
check('CPU_COMPAT=1 disables avx512', gd.includes('cpu.avx512f=off'), true);

// 3. 已有的 GODEBUG 要保留，不能覆盖。
process.env.CPU_COMPAT = '1';
process.env.GODEBUG = 'madvdontneed=1';
launcher.applyCpuCompat();
check('existing GODEBUG is preserved',
    process.env.GODEBUG.startsWith('madvdontneed=1,'), true);

// 4. HostIncompatible 带 reason，调用方靠它写 LINK_FAIL。
const err = new launcher.HostIncompatible('cpu');
check('HostIncompatible keeps the reason', err.reason, 'cpu');
check('HostIncompatible is an Error', err instanceof Error, true);

// 5. probeModule 在没有任何可加载目标时不该抛，只返回空串或原因。
delete process.env.DEBUG_LOG;
delete process.env.CPU_COMPAT;
// probeModule 是 async（fix6 D组分块读 fd）：await 后才是原因串。
launcher.probeModule({ fd: -1, path: '/nonexistent/x.so', buf: Buffer.alloc(0) })
    .then((result) => {
        check('probeModule returns a string', typeof result, 'string');
        check('probeModule does not claim cpu for a missing file', result === 'cpu', false);
    })
    .catch((e) => { check('probeModule does not throw', String(e), ''); })
    .finally(() => {
        delete process.env.GODEBUG;
        delete process.env.CPU_COMPAT;
        console.log('\n%d failed', failed);
        process.exit(failed ? 1 : 0);
    });
