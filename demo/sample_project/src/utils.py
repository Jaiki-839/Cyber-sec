import subprocess
import pickle


def run_backup(filename):
    subprocess.call("tar -czf backup.tar.gz " + filename, shell=True)


def load_cached_object(data_bytes):
    return pickle.loads(data_bytes)


def render_comment(comment_html):
    template = "<div id='comment'></div><script>document.write(comment)</script>"
    return template
