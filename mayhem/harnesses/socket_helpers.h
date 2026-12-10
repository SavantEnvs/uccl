// make_socket_non_blocking / try_send are declared in p2p/util/common.h and
// defined in p2p/util/common.cc, whose other functions need the ibverbs/GPU
// stack at link time. These definitions match common.cc (and upstream's own
// p2p/tests/test_epoll_{server,client}.cc, which do the same thing).
#pragma once
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/types.h>

int make_socket_non_blocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags == -1) return -1;
  return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

ssize_t try_send(int fd, char const* buf, size_t len) {
  ssize_t n = ::send(fd, buf, len, MSG_NOSIGNAL);
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
  return n;
}
