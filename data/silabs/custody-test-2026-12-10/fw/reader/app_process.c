#include "app_process.h"
#include "custody_common.h"
#include <stdio.h>

static void cmd(char c)
{
  if (c == 'R') read_keys();
  if (c == 'V') printf("reader image: no import path linked\n");
}

void app_process_action(void)
{
  run_console("custody-reader", cmd);
}
