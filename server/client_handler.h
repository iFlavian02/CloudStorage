#ifndef PCS_CLIENT_HANDLER_H
#define PCS_CLIENT_HANDLER_H

#include "server/session.h"

void *client_thread_fn(void *arg);
void server_log(const char *fmt, ...);

#endif
