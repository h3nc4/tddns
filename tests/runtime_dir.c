/* Copyright (C) 2026  Henrique Almeida
 * This file is part of tddns.
 *
 * tddns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * tddns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with tddns.  If not, see <https://www.gnu.org/licenses/>.
 */

#define main tddns_main
#include "../tddns.c"
#undef main

static int g_failures = 0;

static void
expect (bool cond, const char *what)
{
  printf ("%s: %s\n", cond ? "ok" : "fail", what);
  if (!cond)
    {
      g_failures++;
    }
}

static bool
is_fallback_dir (int fd)
{
  char fallback[MAX_PATH_LEN];
  snprintf (fallback, sizeof (fallback), "/tmp/tddns-%" PRIuMAX,
            (uintmax_t)getuid ());
  struct stat got;
  struct stat want;
  return fd != -1 && fstat (fd, &got) == 0 && stat (fallback, &want) == 0
         && got.st_dev == want.st_dev && got.st_ino == want.st_ino
         && (want.st_mode & (S_IRWXG | S_IRWXO)) == 0
         && want.st_uid == getuid ();
}

static void
expect_refused (const char *dir, const char *what)
{
  char msg[128];
  int fd = open_private_dir (dir);
  snprintf (msg, sizeof (msg), "%s is refused", what);
  expect (fd == -1, msg);
  if (fd != -1)
    {
      close (fd);
    }

  fd = open_runtime_dir (dir);
  snprintf (msg, sizeof (msg), "%s falls back to /tmp/tddns-<uid>", what);
  expect (is_fallback_dir (fd), msg);
  if (fd != -1)
    {
      close (fd);
    }
}

int
main (void)
{
  char private_dir[] = "/tmp/tddns-test-XXXXXX";
  char loose_dir[] = "/tmp/tddns-test-XXXXXX";
  expect (mkdtemp (private_dir) && mkdtemp (loose_dir), "temporary dirs");

  int fd = open_runtime_dir (private_dir);
  expect (fd != -1 && !is_fallback_dir (fd), "private dir is accepted");
  if (fd != -1)
    {
      close (fd);
    }

  chmod (loose_dir, 0755);
  expect_refused (loose_dir, "dir with mode 0755");

  if (getuid () == 0)
    {
      char foreign_dir[] = "/tmp/tddns-test-XXXXXX";
      expect (mkdtemp (foreign_dir) && chown (foreign_dir, 65534, 65534) == 0,
              "dir owned by uid 65534");
      expect_refused (foreign_dir, "dir with mode 0700 owned by another uid");
      rmdir (foreign_dir);
    }
  else
    {
      printf ("skip: dir owned by another uid needs root\n");
    }

  rmdir (private_dir);
  rmdir (loose_dir);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
