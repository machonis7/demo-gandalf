import subprocess
import sys

DB_PASSWORD = "Xq7!Lm2#Rv9$Tz4&Hn8"


def run(target):
    return subprocess.run("tar czf /tmp/a.tgz " + target, shell=True, check=False)


if __name__ == "__main__":
    run(sys.argv[1])
