import asyncio
import requests
import time
import argparse
from rich.progress import Progress, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn
from rich import print
from rich.console import Console
from operator import itemgetter
import sys
import urllib3

#TODO - добавить auto-filter wildcard domains
#TODO - добавить `--json`, default: False
#TODO - добавить `--html`, default: False
#TODO - добавить `--output`, default: stdout
#TODO - добавить `--rate-limit`, default: None
#TODO - добавить `--server-fingerprint`, default: False

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

pwds_version = "0.4"

console = Console(record=True)

bad_size = None
bad_lines = None
bad_words = None
bad_size_ht = None
bad_lines_ht = None
bad_words_ht = None
found_directories = []
scanned_paths = set()
wordlist = []

scanned_lock = asyncio.Lock()
results_lock = asyncio.Lock()

CONCURRENCY = 10

parser = argparse.ArgumentParser(description="Python Web Directory Scanner by btwnglxs", epilog="EXAMPLE : ./pwds --host 192.168.0.1 --wordlist wordlist.txt --depth 7 --match_codes 200,301,302,401,403 --extensions .bak,~,.tar --user-agent \"Mozilla/5.0\" --timeout 3 --proxy http://127.0.0.1:8080")

parser.add_argument("--target", "-t", type=str, required=True, help="Host to scan (e.g., 192.168.0.1)")
parser.add_argument("--wordlist", "-w", type=str, required=True, help="Directories wordlist")
parser.add_argument("--rate-limit", "-rt", type=int, help="Scan rate limit (requests per second)", default=10)
parser.add_argument("--depth", type=int, help="Maximum recursion depth (default: 4)", default=4)
parser.add_argument("--match_codes", type=str, help="List of match codes (default: 200,301,302,401,403)", default="200,301,302,401,403")
parser.add_argument("--extensions", "-e", type=str, help="List of extensions (default: None)", default=None)
parser.add_argument("--user-agent", type=str, help=f"User-Agent (default: pwds/{pwds_version})", default=f"pwds/{pwds_version}")
parser.add_argument("--timeout", type=int, help="Timeout for requests (default: 2)", default=2)
parser.add_argument("--proxy", type=str, help="Proxy for scanning (default: None)", default=None)
parser.add_argument("--no-recursion", action="store_true", help="Disables recursion")
parser.add_argument("--header", "-H", action="append", help="Header to add to all requests", default=[])

args = parser.parse_args()

valid_codes = [int(code.strip()) for code in args.match_codes.split(",")]
valid_extensions = [ext.strip().lstrip(".") for ext in args.extensions.split(",") if ext.strip()] if args.extensions else []
valid_headers = {}

if args.header:
	for header in args.header:
		if header.startswith("User-Agent"):
			print("\n [bold red][!][/] Invalid header: specify [underline bold]User-Agent[/] with [bold cyan]--user-agent[/] flag.")
			sys.exit(1)
		elif ":" in header:
			key, value = header.split(":", 1)
			valid_headers[key.strip()] = value.strip()

host = f"http://{args.target}" if not args.target.startswith(("http://", "https://")) else args.target
args.timeout = max(args.timeout, 1)
if args.no_recursion:
	args.depth = 0

wordlist_queue = asyncio.Queue(maxsize=100000)

try:
	with open(args.wordlist, "r") as f:
		for line in f:
			word = line.strip().rstrip("/")
			if word and not word.startswith("#"):
				wordlist.append(word)

except FileNotFoundError:
	print(f"\n  [bold red][!][/] File '{args.wordlist}' is not found.")
	sys.exit(1)

except Exception as e:
	print(f"\n  [bold red][!][/] Error reading wordlist: {e}")
	sys.exit(1)

wordlist = list(set(wordlist))
words_per_dir = len(wordlist) * (len(valid_extensions) + 1) if valid_extensions else len(wordlist)

progress_bar = BarColumn(style="underline bold black", complete_style="underline bold blue", finished_style="underline bold green")

class RateLimiter:

	def __init__(self, rps):
		self.rps = rps
		self.request_timestamps = []

	async def acquire(self):
		while True:
			now = time.time()
			self.request_timestamps = [t for t in self.request_timestamps if now - t < 1.0]

			if len(self.request_timestamps) < self.rps:
				self.request_timestamps.append(now)
				return

			await asyncio.sleep(0.05)

rate_limiter = RateLimiter(args.rate_limit)

def banner():

	print(rf"""[bold blue]
                    _
   _ ____      ____| |___
  | '_ \ \ /\ / / _` / __| [bold white]Python Web Directory Scanner[/]
  | |_) \ V  V / (_| \__ \ [bold blue][white]by[/] [link=https://github.com/btwnglxs]btwnglxs[/link][/]
  | .__/ \_/\_/ \__,_|___/ [white]ver-{pwds_version}[/]
  |_|
[/]""")
	print("   [white]─────────────────────────────────────────────────────────────────[/]")
	print("  ")
	print(f"   [bold white]Target      [/]  [white]{host}[/]")
	print(f"   [bold white]Wordlist    [/]  [white]{args.wordlist}[/]")
	print(f"   [bold white]User-Agent  [/]  [white]{args.user_agent}[/]")
	print(f"   [bold white]Rate-Limit  [/]  [white]{args.rate_limit} req/sec[/]")
	print(f"   [bold white]Depth       [/]  [white]{args.depth if args.depth > 1 else 'non-recursive'} / ANY[/]")
	print(f"   [bold white]Match Codes [/]  [white]{args.match_codes}[/]")
	print(f"   [bold white]Timeout     [/]  [white]{args.timeout}[/]")
	print(f"   [bold white]Extensions  [/]  [white]{args.extensions if args.extensions else '-'}[/]")
	print(f"   [bold white]Proxy       [/]  [white]{args.proxy if args.proxy else '-'}[/]")
	if valid_headers:
		for key, value in valid_headers.items():
			print(f"   [bold white]{key.ljust(12)}[/]  [white]{value}[/]")
	else:
		print("   [bold white]Headers     [/]  [white]-[/]")
	print("  ")
	print("   [white]─────────────────────────────────────────────────────────────────[/]")

def get_bad_size():

	global bad_size, bad_lines, bad_words, bad_size_ht, bad_lines_ht, bad_words_ht

	def fetch(url):
		if args.proxy and args.proxy.startswith(("http://", "https://")):
			return requests.get(url, timeout=(5, 5), allow_redirects=False, proxies={"http": args.proxy, "https": args.proxy})
		return requests.get(url, timeout=(5, 5), allow_redirects=False)

	try:
		r = fetch(f"{host}/1106451782365012783512783118644")
		bad_size = int(r.headers.get("content-length", len(r.content)))
		bad_page_text = r.text
		bad_lines = len(bad_page_text.splitlines())
		bad_words = len(bad_page_text.split())

		r_ht = fetch(f"{host}/.ht0912837465160348189031340")
		bad_size_ht = int(r_ht.headers.get("content-length", len(r_ht.content)))
		bad_page_text_ht = r_ht.text
		bad_lines_ht = len(bad_page_text_ht.splitlines())
		bad_words_ht = len(bad_page_text_ht.split())
	except Exception as e:
		print(f"\n  [bold red][!][/] Error during calibration: {e}")
		sys.exit(1)

async def scan_worker(progress, task_id):

	session = requests.Session()
	headers = {"User-Agent": args.user_agent}
	adapter = requests.adapters.HTTPAdapter(pool_connections=100, pool_maxsize=100)
	session.mount("http://", adapter)
	session.mount("https://", adapter)
	session.headers.update(valid_headers)

	if args.proxy:
		proxy_url = args.proxy if args.proxy.startswith(("http://", "https://")) else f"http://{args.proxy}"
		session.proxies = {"http": proxy_url, "https": proxy_url}

	while True:
		task = await wordlist_queue.get()

		if task is None:
			wordlist_queue.task_done()
			break

		base_directory, current_depth = task

		try:
			for word in wordlist:
				words_to_check = [word] + [f"{word}.{ext}" for ext in valid_extensions] if valid_extensions else [word]

				for current_word in words_to_check:
					directory = (f"{base_directory}/{current_word}" if base_directory else current_word)

					async with scanned_lock:
						if directory in scanned_paths:
							progress.advance(task_id)
							continue
						scanned_paths.add(directory)

					url = f"{host}/{directory}"

					await rate_limiter.acquire()

					try:
						with session.get(url, headers=headers, timeout=(args.timeout, args.timeout), allow_redirects=False, stream=True, verify=False) as r:
							length = int(r.headers.get("content-length", 0))

							if (r.status_code in valid_codes and (bad_size is None or length != bad_size) and (bad_size_ht is None or length != bad_size_ht) and not (r.status_code in (301, 302) and length == 0) and not (r.status_code == 200 and length == 0)):

								async with results_lock:
									found_directories.append((directory, r.status_code))

								progress.print(f"   [bold green][+][/] "f"[bold white]/{directory}[/] [white]({r.status_code}, Depth: {current_depth}, CL: {length})[/]")

								if r.status_code in (301, 302) and current_depth < args.depth:
									await wordlist_queue.put((directory, current_depth + 1))
									progress.update(task_id, total=(progress.tasks[task_id].total + words_per_dir))

					except requests.exceptions.RequestException:
						pass

					finally:
						progress.advance(task_id)
		finally:
			wordlist_queue.task_done()

	session.close()

async def main():

	start_time = time.time()
	banner()
	get_bad_size()

	try:
		with Progress(TextColumn("{task.description}"), progress_bar, TaskProgressColumn(), TimeRemainingColumn(), transient=True) as progress:
			task = progress.add_task("[bold white]   Scanning...[/]", total=words_per_dir)

			await wordlist_queue.put(("", 0))

			workers = [asyncio.create_task(scan_worker(progress, task)) for _ in range(CONCURRENCY)]

			await wordlist_queue.join()

			for _ in range(CONCURRENCY):
				await wordlist_queue.put(None)

			await asyncio.gather(*workers)

			if not found_directories:
				print(f"\n[bold yellow]   [!][/] No directories found using wordlist [underline green]{args.wordlist}[/] for [italic cyan]{args.target}[/]\n")
				progress.print("   [white]─────────────────────────────────────────────────────────────────[/]")
			else:
				progress.print("\n   [white]─────────────────────────────────────────────────────────────────[/]")

			print(f"\n   Scanning '[bold cyan]{host}[/]' is [bold green]complete[/].\n")
			elapsed_time = round(time.time() - start_time, 2)
			minutes_elapsed = round((elapsed_time / 60), 2)

			if found_directories:
				print(f"   [bold white]📂 {args.target}[/]")
				sorted_directories = sorted(found_directories, key=itemgetter(0))

				for i, (path, code) in enumerate(sorted_directories):
					depth = path.count("/")
					is_last = (i == len(sorted_directories) - 1)
					icon = "╰" if is_last else "├"
					lines = "─" * (2 + depth * 4)
					name = path.split("/")[-1]

					if code == 200: label = f"[bold green]{name}[/] [white]{code}[/]"
					elif code in [301, 302]: label = f"[bold yellow]{name}[/] [white]{code}[/]"
					elif code in [401, 403]: label = f"[bold red]{name}[/] [white]{code}[/]"
					else: label = f"[white]{name}[/] [white]{code}[/]"

					print(f"   {icon}{lines} {label}")

			if elapsed_time < 60:
				print(f"\n   [italic bright_black]Elapsed time : [bold bright_black]{elapsed_time}[/] seconds.[/]")
			else:
				print(f"\n  [italic bright_black]Elapsed time : [bold bright_black]{minutes_elapsed}[/] minutes.[/]")

	except KeyboardInterrupt:
		print("\n[bold yellow]   [!] KeyboardInterrupt. Quitting...[/]")
		print("\n   [white]─────────────────────────────────────────────────────────────────[/]")
		print(f"\n   Scanning of [bold cyan]{args.target}[/] was [bold yellow]interrupted[/].\n")
		if found_directories:
			print(f"   [bold white]📂 {args.target}[/]")
			sorted_directories = sorted(found_directories, key=itemgetter(0))
			for i, (path, code) in enumerate(sorted_directories):
				depth = path.count("/")
				icon = "╰" if (i == len(sorted_directories) - 1) else "├"
				print(f"   {icon}{'─' * (2 + depth * 4)} {path.split('/')[-1]} [white]{code}[/]")
		sys.exit()

	except Exception as e:
		print(f"   \n  [bold red][!][/] Error : {e}")
		sys.exit(1)

if __name__ == "__main__":
	try:
		asyncio.run(main())

	except KeyboardInterrupt:
		print("\n  [bold yellow][!][/] KeyboardInterrupt.")
		sys.exit(1)

	except Exception as e:
		print(f"\n  [bold red][!][/] Error : {e}")
		sys.exit(1)
