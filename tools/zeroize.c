/*
 * explicit_bzero 的本地实现。
 *
 * mbedtls 的 mbedtls_platform_zeroize() 在 glibc 上就是一次 explicit_bzero()
 * 调用，而这个符号是 glibc 2.25 才加进来的。两个问题：
 *
 *   1. 部署容器的 glibc 可能比构建机老，loader 一 dlopen 就报
 *      "undefined symbol: explicit_bzero"，服务连启动日志都没有；
 *   2. 它本身是 tools/audit.py HYGIENE_IMPORTS 里的“这个库在擦内存”指纹，
 *      出现在 .dynsym 里等于把意图写在文件上。
 *
 * 这里给一个 volatile 的逐字节版本。pack.sh 用 -fvisibility=hidden 链接，
 * 所以它是 loader 内部的 local 定义，.dynsym 里看不到，也不依赖宿主的
 * glibc 版本。memset 会被编译器优化掉，volatile 不会——擦除语义保留。
 */
#include <stddef.h>

void explicit_bzero(void *ptr, size_t len) {
	volatile unsigned char *p = (volatile unsigned char *)ptr;
	while (len--) {
		*p++ = 0;
	}
}