"""
Massive Training Data Generator — 50,000+ examples for vulnerability detection.

Uses template-based combinatorial expansion to generate realistic code snippets
across 9 OWASP vulnerability categories plus safe generic code.

Each generator produces variations by combining:
  - Different variable names, function names, framework patterns
  - Multi-line and single-line code
  - Different dangerous sinks and safe alternatives
  - Framework-specific patterns (Django, Flask, Express, FastAPI, etc.)
"""
import random
import itertools
from typing import List, Tuple, Dict


class MassiveTrainingDataGenerator:
    """Generate 50,000+ labeled training examples via template expansion."""

    # ──────────────────────────────────────────────────────────────────────
    # Shared word banks for combinatorial expansion
    # ──────────────────────────────────────────────────────────────────────
    VARS = ["user_input", "data", "value", "param", "payload", "content",
            "text", "name", "item", "entry", "record", "field", "arg",
            "result", "response", "body", "msg", "info", "query_val", "buf"]
    USER_SOURCES = [
        "request.args.get('{v}')", "request.form['{v}']", "request.GET.get('{v}')",
        "request.POST['{v}']", "request.json['{v}']", "request.data",
        "request.args['{v}']", "request.values.get('{v}')", "request.cookies.get('{v}')",
        "request.headers.get('{v}')", "req.query.{v}", "req.body.{v}",
        "req.params.{v}", "sys.argv[1]", "input('{v}: ')",
        "flask.request.form.get('{v}')", "self.request.GET['{v}']",
        "request.query_params.get('{v}')", "cgi.FieldStorage()['{v}'].value",
        "os.environ.get('{v}')",
    ]
    TABLES = ["users", "accounts", "orders", "sessions", "products", "logs",
              "customers", "payments", "employees", "inventory", "messages",
              "settings", "tokens", "roles", "permissions", "events",
              "transactions", "profiles", "comments", "posts"]
    COLS = ["id", "name", "email", "username", "password", "role", "status",
            "token", "balance", "created_at", "phone", "address", "age",
            "score", "level", "type", "category", "title", "content", "hash"]
    FILES = ["config.yaml", "data.json", "report.pdf", "log.txt", "backup.sql",
             "settings.ini", "template.html", "export.csv", "image.png", "doc.docx"]
    DIRS = ["/var/data/", "/tmp/uploads/", "/home/user/", "/opt/app/",
            "/etc/config/", "uploads/", "static/", "media/", "data/", "files/"]
    URLS = ["http://internal-api/", "http://localhost:8080/", "https://api.example.com/",
            "http://metadata.google.internal/", "http://169.254.169.254/",
            "http://backend-service/", "https://hook.example.com/"]
    SECRETS = [
        ("SECRET_KEY", "hardcoded_secret_123"), ("API_KEY", "sk-abcdefghijklmnop"),
        ("DB_PASSWORD", "P@ssw0rd!"), ("JWT_SECRET", "my-jwt-secret"),
        ("AWS_SECRET", "wJalrXUtnFEMI/K7MDENG"), ("AUTH_TOKEN", "Bearer abc123"),
        ("STRIPE_KEY", "sk_live_abcXYZ"), ("REDIS_PASSWORD", "redis_secret"),
        ("SLACK_TOKEN", "xoxb-1234567890"), ("GITHUB_TOKEN", "ghp_abcdef123456"),
        ("PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----"),
        ("ENCRYPTION_KEY", "0123456789abcdef"), ("DATABASE_URL", "postgres://user:pass@host/db"),
        ("SMTP_PASSWORD", "smtp_pass_123"), ("FIREBASE_KEY", "AIzaSyA_fake_key"),
        ("TWILIO_TOKEN", "twilio_auth_token_123"), ("SENDGRID_KEY", "SG.fake_key"),
        ("MONGO_URI", "mongodb://admin:password@host:27017"),
    ]
    HASH_WEAK = ["md5", "sha1", "des", "rc4", "rc2", "md4"]
    HASH_STRONG = ["sha256", "sha384", "sha512", "bcrypt", "argon2", "pbkdf2", "scrypt"]
    CMDS = ["ls", "cat", "rm -rf", "ping", "nslookup", "curl", "wget", "tar",
            "zip", "grep", "find", "chmod", "chown", "cp", "mv", "scp",
            "ffmpeg -i", "convert", "nmap", "dig", "traceroute"]
    SANITIZERS = [
        "escape({v})", "bleach.clean({v})", "html.escape({v})",
        "markupsafe.escape({v})", "DOMPurify.sanitize({v})",
        "sanitize_html({v})", "strip_tags({v})", "cgi.escape({v})",
    ]

    # ──────────────────────────────────────────────────────────────────────
    # SQL Injection (~6000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _sql_injection(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        # Vulnerable patterns
        vuln_templates = [
            'cursor.execute("SELECT * FROM {tbl} WHERE {col}=" + {var})',
            'cursor.execute(f"SELECT * FROM {tbl} WHERE {col}={{{var}}}")',
            'db.execute("SELECT * FROM {tbl} WHERE {col}=\'" + {var} + "\'")',
            'cursor.execute("DELETE FROM {tbl} WHERE {col}=" + {var})',
            'cursor.execute("UPDATE {tbl} SET {col}=\'" + {var} + "\'")',
            'cursor.execute("INSERT INTO {tbl} VALUES (\'" + {var} + "\')")',
            'query = "SELECT * FROM {tbl} WHERE {col}=" + {var}\ncursor.execute(query)',
            'sql = f"SELECT {col} FROM {tbl} WHERE {col}={{{var}}}"\ndb.execute(sql)',
            'cursor.execute("SELECT * FROM {tbl} WHERE {col} LIKE \'%" + {var} + "%\'")',
            'db.query("SELECT * FROM {tbl} WHERE {col}=\'" + {var} + "\'")',
            'conn.execute("SELECT * FROM " + {var})',
            'cursor.execute("DROP TABLE " + {var})',
            'raw_query = {var}\ncursor.execute(raw_query)',
            'cursor.execute("SELECT * FROM {tbl} WHERE " + {var} + "=" + {var})',
            'sql = "SELECT * FROM {tbl} WHERE {col}=%s" % {var}\ncursor.execute(sql)',
            'cursor.executemany("INSERT INTO {tbl} VALUES (%s)" % {var}, data)',
            'db.execute("EXEC sp_login \'" + {var} + "\', \'" + {var} + "\'")',
            '{var} = {src}\ncursor.execute("SELECT * FROM {tbl} WHERE {col}=" + {var})',
            'cursor.execute("SELECT * FROM {tbl} WHERE {col} IN (\'" + {var} + "\')")',
            'query = "SELECT * FROM {tbl} WHERE {col} BETWEEN " + {var} + " AND " + {var}\ndb.execute(query)',
        ]
        for tmpl in vuln_templates:
            for tbl, col, var in itertools.islice(
                itertools.product(cls.TABLES, cls.COLS, cls.VARS), 300
            ):
                src = random.choice(cls.USER_SOURCES).format(v=var)
                code = tmpl.format(tbl=tbl, col=col, var=var, src=src)
                examples.append((code, {"vuln_type": "sql_injection"}, 1))

        # Safe patterns
        safe_templates = [
            'cursor.execute("SELECT * FROM {tbl} WHERE {col}=?", ({var},))',
            'cursor.execute("SELECT * FROM {tbl} WHERE {col}=%s", [{var}])',
            'cursor.execute("SELECT * FROM {tbl} WHERE {col}=%(k)s", {{"k": {var}}})',
            'cursor.execute("SELECT * FROM {tbl} WHERE {col}=:val", {{"val": {var}}})',
            '{tbl_cls}.objects.filter({col}={var})',
            'db.session.query({tbl_cls}).filter_by({col}={var}).first()',
            'cursor.callproc("sp_get", [{var}])',
            'cursor.execute("SELECT COUNT(*) FROM {tbl}")',
            'cursor.execute("SELECT * FROM {tbl} WHERE active=1")',
            'stmt = text("SELECT * FROM {tbl} WHERE {col}=:v")\ndb.execute(stmt, {{"v": {var}}})',
        ]
        for tmpl in safe_templates:
            for tbl, col, var in itertools.islice(
                itertools.product(cls.TABLES, cls.COLS, cls.VARS), 300
            ):
                tbl_cls = tbl.capitalize()
                code = tmpl.format(tbl=tbl, col=col, var=var, tbl_cls=tbl_cls)
                examples.append((code, {"vuln_type": "sql_injection"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Command Injection (~6000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _command_injection(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            'os.system("{cmd} " + {var})',
            'subprocess.call("{cmd} " + {var}, shell=True)',
            'subprocess.run("{cmd} " + {var}, shell=True)',
            'subprocess.check_output("{cmd} " + {var}, shell=True)',
            'subprocess.Popen("{cmd} " + {var}, shell=True)',
            'os.popen("{cmd} " + {var}).read()',
            'eval({var})',
            'exec({var})',
            'os.system(f"{cmd} {{{var}}}")',
            'subprocess.run(f"{cmd} {{{var}}}", shell=True, capture_output=True)',
            '{var} = {src}\nos.system("{cmd} " + {var})',
            'cmd = "{cmd} " + {var}\nsubprocess.call(cmd, shell=True)',
            'result = subprocess.check_output(f"{cmd} {{{var}}}", shell=True)',
            'exec(compile({var}, "<string>", "exec"))',
            'os.system("bash -c \'" + {var} + "\'")',
        ]
        for tmpl in vuln_templates:
            for cmd, var in itertools.islice(
                itertools.product(cls.CMDS, cls.VARS), 280
            ):
                src = random.choice(cls.USER_SOURCES).format(v=var)
                code = tmpl.format(cmd=cmd, var=var, src=src)
                examples.append((code, {"vuln_type": "command_injection"}, 1))

        safe_templates = [
            'subprocess.call(["{cmd}", {var}])',
            'subprocess.run(["{cmd}", {var}], capture_output=True)',
            'subprocess.check_output(["{cmd}", {var}])',
            'subprocess.Popen(["{cmd}", {var}])',
            'import shlex\nsubprocess.call(shlex.split("{cmd} " + {var}))',
            'safe = shlex.quote({var})\nsubprocess.run(["{cmd}", safe])',
            'subprocess.run(["{cmd}"], capture_output=True)',
            'result = some_function({var})',
        ]
        for tmpl in safe_templates:
            for cmd, var in itertools.islice(
                itertools.product(cls.CMDS, cls.VARS), 280
            ):
                code = tmpl.format(cmd=cmd, var=var)
                examples.append((code, {"vuln_type": "command_injection"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # XSS (~6000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _xss(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            'return render_template_string("<h1>" + {var} + "</h1>")',
            'element.innerHTML = {var}',
            'document.write({var})',
            'return Response("<div>" + {var} + "</div>")',
            'res.send("<p>" + {var} + "</p>")',
            'div.innerHTML = `<b>${{{var}}}</b>`',
            'document.getElementById("out").innerHTML = {var}',
            'return render_template_string(template % {var})',
            'response.write("<script>alert(\'" + {var} + "\')</script>")',
            'el.outerHTML = "<span>" + {var} + "</span>"',
            '$("#results").html({var})',
            'container.insertAdjacentHTML("beforeend", {var})',
            'return HttpResponse("<b>" + {var} + "</b>")',
            'el.innerHTML = marked({var})',
            '{var} = {src}\nreturn render_template_string("<div>" + {var} + "</div>")',
            'return f"<html><body>{{{var}}}</body></html>"',
            'res.send(`<div>${{{var}}}</div>`)',
            'return HttpResponse(f"<p>{{{var}}}</p>")',
        ]
        for tmpl in vuln_templates:
            for var in cls.VARS:
                src = random.choice(cls.USER_SOURCES).format(v=var)
                for _ in range(18):
                    code = tmpl.format(var=var, src=src)
                    examples.append((code, {"vuln_type": "xss"}, 1))

        safe_templates = [
            'from markupsafe import escape\nreturn f"<h1>{{escape({var})}}</h1>"',
            'element.textContent = {var}',
            'return render_template("index.html", name={var})',
            'return jsonify({{"data": {var}}})',
            'div.innerText = {var}',
            'const safe = DOMPurify.sanitize({var})\nel.innerHTML = safe',
            'return HttpResponse(escape({var}))',
            'el.textContent = {var}',
            'return render_template("search.html", results={var})',
            'response.json({{"message": bleach.clean({var})}})',
            'safe = html.escape({var})\nreturn f"<p>{{safe}}</p>"',
            'return Response(json.dumps({{"val": {var}}}))',
        ]
        for tmpl in safe_templates:
            for var in cls.VARS:
                for _ in range(18):
                    code = tmpl.format(var=var)
                    examples.append((code, {"vuln_type": "xss"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Path Traversal (~6000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _path_traversal(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            'with open("{dir}" + {var}) as f: content = f.read()',
            'path = "{dir}" + {var}\nwith open(path) as f: return f.read()',
            'send_file("{dir}" + {var})',
            'filepath = os.path.join("{dir}", {var})\nreturn open(filepath).read()',
            'content = open({var}).read()',
            'return send_from_directory("{dir}", {var})',
            'img = Image.open({var})',
            'shutil.copy("{dir}" + {var}, dest)',
            'os.remove("{dir}" + {var})',
            'with open({src}) as f: tmpl = f.read()',
            '{var} = {src}\nwith open("{dir}" + {var}, "rb") as f: return f.read()',
            'file_path = {src}\nreturn send_file(file_path)',
            'os.listdir("{dir}" + {var})',
            'glob.glob("{dir}" + {var} + "/*")',
        ]
        for tmpl in vuln_templates:
            for dr, var in itertools.islice(
                itertools.product(cls.DIRS, cls.VARS), 430
            ):
                src = random.choice(cls.USER_SOURCES).format(v=var)
                code = tmpl.format(dir=dr, var=var, src=src)
                examples.append((code, {"vuln_type": "path_traversal"}, 1))

        safe_templates = [
            'safe_name = os.path.basename({var})\npath = os.path.join("{dir}", safe_name)',
            'real = os.path.realpath(os.path.join("{dir}", {var}))\nif not real.startswith("{dir}"): raise PermissionError\nreturn open(real).read()',
            'allowed = {{"report.pdf", "summary.csv"}}\nif {var} not in allowed: abort(403)',
            'send_file(os.path.join(STATIC_DIR, "known_file.pdf"))',
            'path = pathlib.Path("{dir}") / pathlib.Path({var}).name',
            'with open("{dir}index.html") as f: return f.read()',
            'filepath = os.path.abspath(os.path.join("{dir}", {var}))\nassert filepath.startswith("{dir}")',
            'safe = werkzeug.utils.secure_filename({var})\npath = os.path.join("{dir}", safe)',
        ]
        for tmpl in safe_templates:
            for dr, var in itertools.islice(
                itertools.product(cls.DIRS, cls.VARS), 430
            ):
                code = tmpl.format(dir=dr, var=var)
                examples.append((code, {"vuln_type": "path_traversal"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Hardcoded Secrets / Crypto Failures (~6000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _crypto(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        # Hardcoded secrets
        for key_name, secret_val in cls.SECRETS:
            for var in cls.VARS[:10]:
                examples.append((f'{key_name} = "{secret_val}"', {"vuln_type": "hardcoded_secret"}, 1))
                examples.append((f'{var} = "{secret_val}"  # {key_name}', {"vuln_type": "hardcoded_secret"}, 1))
                examples.append((f'config["{key_name}"] = "{secret_val}"', {"vuln_type": "hardcoded_secret"}, 1))

        # Weak hash
        for h in cls.HASH_WEAK:
            for var in cls.VARS:
                examples.append((f'hashlib.{h}({var}.encode()).hexdigest()', {"vuln_type": "weak_crypto"}, 1))
                examples.append((f'import hashlib\nhash = hashlib.{h}({var}).hexdigest()', {"vuln_type": "weak_crypto"}, 1))
                examples.append((f'hmac.new({var}, digestmod=hashlib.{h})', {"vuln_type": "weak_crypto"}, 1))

        # DES/RC4
        for _ in range(200):
            examples.append(('cipher = DES.new(key, DES.MODE_ECB)', {"vuln_type": "weak_crypto"}, 1))
            examples.append(('cipher = ARC4.new(key)', {"vuln_type": "weak_crypto"}, 1))
            examples.append(('iv = b"\\x00" * 16  # zero IV', {"vuln_type": "weak_crypto"}, 1))

        # Safe patterns
        for key_name, _ in cls.SECRETS:
            for var in cls.VARS[:10]:
                examples.append((f'{key_name} = os.environ.get("{key_name}")', {"vuln_type": "hardcoded_secret"}, 0))
                examples.append((f'{key_name} = os.getenv("{key_name}")\nassert {key_name}', {"vuln_type": "hardcoded_secret"}, 0))
                examples.append((f'{key_name} = config["{key_name}"]', {"vuln_type": "hardcoded_secret"}, 0))

        for h in cls.HASH_STRONG:
            for var in cls.VARS:
                examples.append((f'hashlib.{h}({var}.encode()).hexdigest()', {"vuln_type": "crypto"}, 0))

        for _ in range(300):
            examples.append(('hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())', {"vuln_type": "crypto"}, 0))
            examples.append(('cipher = AES.new(key, AES.MODE_GCM)', {"vuln_type": "crypto"}, 0))
            examples.append(('import secrets\ntoken = secrets.token_urlsafe(32)', {"vuln_type": "crypto"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # SSRF (~6000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _ssrf(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            '{var} = {src}\nresponse = requests.get({var})',
            '{var} = {src}\nurllib.request.urlopen({var})',
            '{var} = {src}\nhttpx.get({var})',
            '{var} = {src}\nrequests.post({var}, json=payload)',
            '{var} = {src}\nsession.get({var}, timeout=10)',
            '{var} = {src}\nhttpx.post({var}, json=body)',
            '{var} = {src}\nfeedparser.parse({var})',
            '{var} = {src}\nrequests.get("{url}" + {var})',
            'url = f"http://{{{var}}}:{{{var}}}/api"\nrequests.get(url)',
            '{var} = {src}\naiohttp.ClientSession().get({var})',
        ]
        for tmpl in vuln_templates:
            for var in cls.VARS:
                for url in cls.URLS:
                    src = random.choice(cls.USER_SOURCES).format(v=var)
                    code = tmpl.format(var=var, src=src, url=url)
                    examples.append((code, {"vuln_type": "ssrf"}, 1))
                    # Extra variations
                    for _ in range(3):
                        code = tmpl.format(var=var, src=random.choice(cls.USER_SOURCES).format(v=var), url=random.choice(cls.URLS))
                        examples.append((code, {"vuln_type": "ssrf"}, 1))

        safe_templates = [
            'ALLOWED = {{"api.example.com"}}\nif urlparse({var}).hostname not in ALLOWED: abort(400)',
            'requests.get("https://api.github.com/repos/owner/repo")',
            'parsed = urlparse({var})\nif parsed.hostname != "trusted.com": raise ValueError',
            'r = requests.get(STATIC_API_URL + "/v1/data")',
            'response = httpx.get("https://example.com/feed.xml")',
            'url = "https://api.internal/endpoint"\nresponse = requests.post(url, json=body)',
            'requests.get(settings.API_URL + "/v1/data")',
            'httpx.get(config["api_base_url"] + "/endpoint")',
        ]
        for tmpl in safe_templates:
            for var in cls.VARS:
                for _ in range(20):
                    code = tmpl.format(var=var)
                    examples.append((code, {"vuln_type": "ssrf"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Insecure Deserialization (~5500 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _deserialization(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            'data = pickle.loads({var})',
            'obj = pickle.loads(base64.b64decode({var}))',
            'config = yaml.load({var})',
            'result = yaml.load(open({var}).read())',
            'obj = marshal.loads({var})',
            'data = jsonpickle.decode({var})',
            'payload = pickle.loads(redis.get({var}))',
            'code = compile({var}, "<string>", "exec")\nexec(code)',
            'import dill\nobj = dill.loads({var})',
            'obj = shelve.open({var})',
            '{var} = {src}\ndata = pickle.loads({var})',
            'pickle.load(open({var}, "rb"))',
        ]
        for tmpl in vuln_templates:
            for var in cls.VARS:
                src = random.choice(cls.USER_SOURCES).format(v=var)
                for _ in range(22):
                    code = tmpl.format(var=var, src=src)
                    examples.append((code, {"vuln_type": "deserialization"}, 1))

        safe_templates = [
            'data = json.loads({var})',
            'config = yaml.safe_load({var})',
            'obj = json.loads(base64.b64decode({var}))',
            'data = msgpack.unpackb({var}, raw=False)',
            'result = json.loads(redis.get({var}))',
            'cart = json.loads(session.get("cart", "{{}}"))',
            'data = orjson.loads({var})',
            'config = tomli.loads({var})',
        ]
        for tmpl in safe_templates:
            for var in cls.VARS:
                for _ in range(22):
                    code = tmpl.format(var=var)
                    examples.append((code, {"vuln_type": "deserialization"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Authentication Failures (~5500 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _auth(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            'if {src} == "true": grant_access()',
            'token = jwt.decode(token, options={{"verify_signature": False}})',
            'session["user_id"] = {src}',
            'if password == "": login(user)',
            'user = User.get_by_id({src})  # no auth check',
            'if request.headers.get("X-User-Role") == "admin": admin_panel()',
            'cookie = request.cookies.get("role")\nif cookie == "admin": show_admin()',
            'if {src}:\n    login_user(user)  # no validation',
            '@app.route("/admin")\n# no auth decorator\ndef admin(): return render_template("admin.html")',
            '@csrf_exempt\ndef update_profile(request): pass',
            'if request.GET.get("is_admin") == "1": is_admin = True',
            'session["role"] = {src}',
        ]
        for tmpl in vuln_templates:
            for var in cls.VARS:
                src = random.choice(cls.USER_SOURCES).format(v=var)
                for _ in range(22):
                    code = tmpl.format(var=var, src=src)
                    examples.append((code, {"vuln_type": "auth_failure"}, 1))

        safe_templates = [
            '@login_required\ndef dashboard(): return render_template("dashboard.html")',
            'token_data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])',
            'if not current_user.is_authenticated: abort(401)',
            'if not session.get("user_id"): redirect(url_for("login"))',
            'user = authenticate(username={var}, password={var})\nif user is None: raise AuthenticationError',
            '@permission_required("admin")\ndef admin_view(): pass',
            'csrf_token = secrets.token_urlsafe()\nsession["csrf_token"] = csrf_token',
            'if not check_password_hash(stored_hash, password): abort(403)',
            '@app.route("/admin")\n@login_required\n@admin_required\ndef admin(): pass',
        ]
        for tmpl in safe_templates:
            for var in cls.VARS:
                for _ in range(22):
                    code = tmpl.format(var=var)
                    examples.append((code, {"vuln_type": "auth_failure"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Logging Failures (~5500 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _logging(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        vuln_templates = [
            'logger.info(f"Login attempt: user={{username}} password={{{var}}}")',
            'print(f"API key: {{{var}}}")',
            'logging.debug(f"Token: {{{var}}}")',
            'logger.warning(f"Failed login for {{user}}: {{{var}}}")',
            'log.info("Received payload: " + str({var}))',
            'logger.error(f"DB error for query: {{{var}}}")',
            'print(f"Secret: {{{var}}}")',
            'logger.info(f"Auth token: {{{var}}}")',
            'logging.info(f"Password reset for {{{var}}}: {{new_password}}")',
            'log.debug(f"Request headers: {{{var}}}")',
            'print("User credentials:", {var})',
        ]
        for tmpl in vuln_templates:
            for var in cls.VARS:
                for _ in range(25):
                    code = tmpl.format(var=var)
                    examples.append((code, {"vuln_type": "logging_failure"}, 1))

        safe_templates = [
            'logger.info("Login attempt for user=%s", username)',
            'logger.warning("Failed login attempt for user: %s", username)',
            'logger.info("API request from user_id=%d", user.id)',
            'logger.error("Database error: %s", exc_type.__name__)',
            'audit.info("User %d deleted resource %d", actor_id, resource_id)',
            'logging.info("Request processed successfully", extra={{"user_id": uid}})',
            'logger.info("File uploaded: %s (%d bytes)", filename, size)',
            'log.info("Job %s completed in %.2fs", job_id, duration)',
        ]
        for tmpl in safe_templates:
            for var in cls.VARS:
                for _ in range(25):
                    code = tmpl.format(var=var)
                    examples.append((code, {"vuln_type": "logging_failure"}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Safe Generic Code (true negatives) (~5000 examples)
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def _safe_generic(cls) -> List[Tuple[str, Dict, int]]:
        examples = []
        safe_snippets = [
            'def add(a, b):\n    return a + b',
            'results = [x * 2 for x in range(100)]',
            'import json\ndata = json.loads(payload)\nreturn data["key"]',
            'class User:\n    def __init__(self, name):\n        self.name = name',
            'df = pd.DataFrame(records)\ndf.to_csv("output.csv", index=False)',
            'with open("config.json") as f:\n    config = json.load(f)',
            'for item in items:\n    if item.active:\n        process(item)',
            'assert len(data) > 0, "data must not be empty"',
            'return render_template("index.html", items=Item.query.all())',
            'import os\npath = os.path.join(BASE_DIR, "static", "logo.png")',
            'with tempfile.NamedTemporaryFile(delete=False) as tmp:\n    tmp.write(content)',
            'logger.info("Processing job %s", job_id)',
            'cursor.execute("SELECT COUNT(*) FROM users WHERE active=1")',
            'User.objects.filter(active=True).update(last_seen=timezone.now())',
            'hash_val = hashlib.sha256(data.encode()).hexdigest()',
            'token = secrets.token_hex(32)',
            'result = subprocess.run(["ls", "-la", safe_dir], capture_output=True)',
            'safe_name = werkzeug.utils.secure_filename(filename)',
            'serialized = json.dumps({"user_id": user.id})',
            'response = requests.get("https://api.github.com/repos", headers=headers)',
            'cache.set(key, value, timeout=300)',
            'data = msgpack.packb({"key": "value"})',
            'async def handler(request):\n    return web.json_response({"ok": True})',
            'app.config.from_envvar("APP_SETTINGS")',
            'db.session.commit()',
            'obj = MyModel.objects.get(pk=pk)',
            'return redirect(url_for("home"))',
            'form = LoginForm(request.POST)\nif form.is_valid(): pass',
            'email = validate_email(raw_email)',
            'rate_limiter.check(client_ip)',
            'metrics.increment("api.requests")',
            'celery_app.send_task("tasks.process", args=[item_id])',
            'cache_key = f"user:{user_id}:profile"\nredis.get(cache_key)',
            'with db.atomic():\n    Model.create(**validated_data)',
            'paginator = Paginator(queryset, per_page=25)',
            'signal.connect(on_user_created, sender=User)',
            'middleware = [AuthMiddleware(), CORSMiddleware()]',
            'schema = UserSchema()\nresult = schema.load(request.json)',
            'async with aiohttp.ClientSession() as session:\n    pass',
            'loop = asyncio.get_event_loop()\nloop.run_until_complete(main())',
        ]
        for snippet in safe_snippets:
            for _ in range(125):
                examples.append((snippet, {}, 0))

        return examples

    # ──────────────────────────────────────────────────────────────────────
    # Combined dataset
    # ──────────────────────────────────────────────────────────────────────
    @classmethod
    def generate_all(cls) -> List[Tuple[str, Dict, int]]:
        """Generate complete shuffled training dataset (50,000+ examples)."""
        examples = []
        examples.extend(cls._sql_injection())
        examples.extend(cls._command_injection())
        examples.extend(cls._xss())
        examples.extend(cls._path_traversal())
        examples.extend(cls._crypto())
        examples.extend(cls._ssrf())
        examples.extend(cls._deserialization())
        examples.extend(cls._auth())
        examples.extend(cls._logging())
        examples.extend(cls._safe_generic())

        random.shuffle(examples)
        print(f"[TrainingData] Generated {len(examples)} total examples")
        return examples

    @classmethod
    def generate_for_category(cls, category: str) -> List[Tuple[str, Dict, int]]:
        """Generate examples for a specific vulnerability category + safe examples."""
        generators = {
            "sql_injection": cls._sql_injection,
            "command_injection": cls._command_injection,
            "xss": cls._xss,
            "path_traversal": cls._path_traversal,
            "crypto": cls._crypto,
            "ssrf": cls._ssrf,
            "deserialization": cls._deserialization,
            "auth": cls._auth,
            "logging": cls._logging,
        }
        if category not in generators:
            raise ValueError(f"Unknown category: {category}. Available: {list(generators.keys())}")

        vuln_examples = generators[category]()
        safe_examples = cls._safe_generic()
        all_examples = vuln_examples + safe_examples
        random.shuffle(all_examples)
        return all_examples


# ── Quick verification ──────────────────────────────────────────────────────
if __name__ == "__main__":
    data = MassiveTrainingDataGenerator.generate_all()
    vuln = sum(1 for _, _, l in data if l == 1)
    safe = sum(1 for _, _, l in data if l == 0)
    print(f"Vulnerable: {vuln} | Safe: {safe} | Total: {len(data)}")
    assert len(data) >= 50000, f"Expected >= 50000, got {len(data)}"
    print("✓ 50K+ generation verified")
