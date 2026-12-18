#include <limits.h>
#include <pwd.h>
#include <grp.h>
#include <stdio.h>
#include <unistd.h>

/* ---------- readlink() terminator (CERT POS30-C) ---------- */

void readlink_bad_statement(void)
{
	char exe[PATH_MAX];
	ssize_t n;

	n = readlink("/proc/self/exe", exe, sizeof(exe));
	if (n < 0)
		return;
	// ruleid: c-readlink-no-room-for-terminator
	exe[n] = '\0';
}

void readlink_bad_condition(void)
{
	char progname[PATH_MAX];
	int n;

	if ((n = readlink("/proc/self/exe", progname, sizeof(progname))) < 0) {
		return;
	}
	// ruleid: c-readlink-no-room-for-terminator
	progname[n] = '\0';
}

void readlink_bad_array_size(void)
{
	char target[PATH_MAX];
	ssize_t len = readlink("/tmp/link", target, PATH_MAX);
	if (len >= 0)
		// ruleid: c-readlink-no-room-for-terminator
		target[len] = 0;
}

void readlink_ok_minus_one(void)
{
	char exe[PATH_MAX];
	ssize_t n;

	if ((n = readlink("/proc/self/exe", exe, sizeof(exe) - 1)) < 0)
		return;
	// ok: c-readlink-no-room-for-terminator
	exe[n] = '\0';
}

int readlink_ok_parameter(char *name, size_t namelen)
{
	int n;

	if ((n = readlink("/tmp/link", name, namelen - 1)) >= 0) {
		// ok: c-readlink-no-room-for-terminator
		name[n] = '\0';
		return 0;
	}
	return -1;
}

void readlink_ok_checked(void)
{
	char exe[PATH_MAX];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe));

	if (n < 0 || n >= (ssize_t)sizeof(exe))
		return;
	// ok: c-readlink-no-room-for-terminator
	exe[n] = '\0';
}

/* ---------- getpwnam_r() and friends ---------- */

int pw_bad_negative_check(const char *user)
{
	char buf[1024];
	struct passwd pw;
	struct passwd *result;
	int ret;

	ret = getpwnam_r(user, &pw, buf, sizeof(buf), &result);
	// ruleid: c-getpw-r-wrong-error-check
	if (ret < 0)
		return ret;
	// ruleid: c-getpw-r-result-unchecked
	return (int)pw.pw_uid;
}

int gr_bad_negative_check(gid_t gid)
{
	char buf[1024];
	struct group gr;
	struct group *result;
	int rc = getgrgid_r(gid, &gr, buf, sizeof(buf), &result);

	// ruleid: c-getpw-r-wrong-error-check
	if (rc < 0) {
		return -1;
	}
	return result ? 0 : -1;
}

int pw_bad_result_unchecked(const char *user)
{
	char buf[1024];
	struct passwd pw;
	struct passwd *result;

	if (getpwnam_r(user, &pw, buf, sizeof(buf), &result) != 0)
		return -1;
	// ruleid: c-getpw-r-result-unchecked
	return (int)pw.pw_uid;
}

int pw_ok(const char *user)
{
	char buf[1024];
	struct passwd pw;
	struct passwd *result;
	int ret = getpwnam_r(user, &pw, buf, sizeof(buf), &result);

	// ok: c-getpw-r-wrong-error-check
	if (ret != 0 || result == NULL)
		return -1;
	// ok: c-getpw-r-result-unchecked
	return (int)pw.pw_uid;
}

int pw_ok_not(const char *user)
{
	char buf[1024];
	struct passwd pw;
	struct passwd *result;

	if (getpwnam_r(user, &pw, buf, sizeof(buf), &result) || !result)
		return -1;
	// ok: c-getpw-r-result-unchecked
	return (int)pw.pw_uid;
}

int pw_ok_inside(uid_t uid)
{
	char buf[1024];
	struct passwd pw;
	struct passwd *result = NULL;

	getpwuid_r(uid, &pw, buf, sizeof(buf), &result);
	if (result != NULL) {
		// ok: c-getpw-r-result-unchecked
		return pw.pw_gid == 0;
	}
	return -1;
}

void readlink_ok_guarded_write(void)
{
	char exe[PATH_MAX];
	ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe));

	if (n >= 0 && (size_t)n < sizeof(exe))
		// ok: c-readlink-no-room-for-terminator
		exe[n] = '\0';
}
