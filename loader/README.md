# loader

`loader.c` 是最终交付 `libjpeg.so` 的 C 壳：内嵌 xz 压缩的内层 Go
`.so`（garble -tiny 构建），首次调用时解压到 sealed memfd、
同进程 `dlopen(/proc/self/fd/<n>)`、转发 `jpeg_start/jpeg_stop/
jpeg_status`（+ `Start/Stop/Status`），随后 `madvise(DONTNEED)`
丢弃载荷页。不起子进程、不落盘载荷文件。

运行时依赖：`liblzma.so.5`（dlopen，无 DT_NEEDED；Python `lzma`
模块能用的环境都有）。缺失时 `jpeg_start()` 返回 -1、
`jpeg_status()` 报 `loader_error` code 1。

构建见 `../build.sh`（garble 内层 → `xz -9e` → gcc 打包）。
`payload.xz` 由构建生成，不入库。
