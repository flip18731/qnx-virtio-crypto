/* SPDX-License-Identifier: Apache-2.0
 * Only linked into the isolated test installer. Alter its own staging file
 * after sync to check the final readback before publication.
 */
#include <unistd.h>
#include <stdio.h>

extern int __real_fsync(int);
int __wrap_fsync(int fd)
{
    unsigned char b;
    if (__real_fsync(fd) || pread(fd,&b,1,7) != 1) return -1;
    b ^= 1;
    if (pwrite(fd,&b,1,7) != 1) return -1;
    puts("LAB altered staging file after sync");
    return 0;
}
