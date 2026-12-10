// Fuzzes the p2p out-of-band metadata server (p2p/util/epoll_server.cc) the
// way a remote peer reaches it: the input is the raw byte stream a TCP client
// sends to the server (u32 big-endian length-framed messages). The handler
// mirrors the first block of the endpoints' process_meta: a payload that is a
// notification (deserialize_notify_msg) is queued on notify_list, anything
// else is answered by echoing it back, which drives the server's response
// path (try_send, partial sends, EPOLLOUT).
//
// State kept across inputs on purpose: one EpollServer (listening socket +
// event-loop thread). Every input uses a fresh connection, and the harness
// waits until the server has closed that connection (it closes on peer EOF),
// so no per-connection state survives; notify_list is cleared per input.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>

#include "socket_helpers.h"
#include "util/epoll_server.h"

static std::unique_ptr<EpollServer> server;

static void handle_meta(std::string const& input, std::string& output,
                        std::string const& /*client_ip*/, int /*client_port*/) {
  NotifyMsg notify;
  if (deserialize_notify_msg(input, notify)) {
    std::lock_guard<std::mutex> lock(notify_mutex);
    notify_list.push_back(std::move(notify));
    return;
  }
  output = input;
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  // The server logs every accepted connection to std::cout.
  std::cout.setstate(std::ios::failbit);
  server = std::make_unique<EpollServer>(0, handle_meta);
  if (!server->start()) abort();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) abort();
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(server->get_port());
  inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  if (connect(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) abort();
  make_socket_non_blocking(s);

  // Send the whole input, then half-close; read replies concurrently so a
  // large echo can't fill both socket buffers. The server closes the
  // connection when it reads our EOF, which ends the loop.
  size_t sent = 0;
  bool shut = false;
  char buf[65536];
  while (true) {
    if (sent == size && !shut) {
      shutdown(s, SHUT_WR);
      shut = true;
    }
    pollfd p{s, static_cast<short>(POLLIN | (shut ? 0 : POLLOUT)), 0};
    if (poll(&p, 1, -1) < 0) continue;
    if (p.revents & POLLOUT) {
      ssize_t n = send(s, data + sent, size - sent, MSG_NOSIGNAL);
      if (n > 0) sent += n;
      else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
    }
    if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
      ssize_t n = recv(s, buf, sizeof(buf), 0);
      if (n == 0) break;
      if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
    }
  }
  close(s);

  std::lock_guard<std::mutex> lock(notify_mutex);
  notify_list.clear();
  return 0;
}
