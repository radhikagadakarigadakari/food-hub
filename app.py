import os, sqlite3, secrets
from datetime import date, timedelta
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
PER_PAGE = 5
STATUSES = ["Pending", "Preparing", "Delivered", "Cancelled"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS foods(id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  category_id INTEGER NOT NULL REFERENCES categories(id), price REAL NOT NULL, available INTEGER NOT NULL CHECK(available IN (0,1)));
CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT UNIQUE NOT NULL,
  email TEXT NOT NULL, city TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
  food_id INTEGER NOT NULL REFERENCES foods(id), quantity INTEGER NOT NULL, price REAL NOT NULL, total REAL NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('Pending','Preparing','Delivered','Cancelled')), order_date TEXT NOT NULL);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

def q(sql, args=()):
    return db().execute(sql, args).fetchall()

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def init_db():
    con = sqlite3.connect(DB)
    con.executescript(SCHEMA)
    if not con.execute("SELECT 1 FROM users").fetchone():
        with con:
            for u, p, r in [("admin", "admin123", "admin"), ("user", "user123", "user")]:
                con.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)", (u, generate_password_hash(p), r))
            con.executemany("INSERT INTO categories(name,description) VALUES(?,?)", [
                ("Pizza", "Wood fired pizzas"), ("Burgers", "Grilled burgers"), ("South Indian", "Traditional tiffin"),
                ("Beverages", "Hot and cold drinks"), ("Desserts", "Sweet treats")])
            foods = [("Margherita", 1, 199), ("Paneer Tikka Pizza", 1, 279), ("Veg Burger", 2, 99),
                     ("Cheese Burger", 2, 139), ("Masala Dosa", 3, 80), ("Idli Vada", 3, 60),
                     ("Cold Coffee", 4, 90), ("Masala Chai", 4, 20), ("Gulab Jamun", 5, 50), ("Brownie", 5, 120)]
            con.executemany("INSERT INTO foods(name,category_id,price,available) VALUES(?,?,?,1)", foods)
            people = [("Aarav Patil", "Belagavi"), ("Sneha Kulkarni", "Khanapur"), ("Rahul Desai", "Hubballi"),
                      ("Priya Naik", "Belagavi"), ("Kiran Joshi", "Dharwad"), ("Meera Shet", "Khanapur"),
                      ("Vikram Rao", "Belagavi")]
            for i, (n, c) in enumerate(people):
                con.execute("INSERT INTO customers(name,phone,email,city) VALUES(?,?,?,?)",
                            (n, f"900000000{i}", n.split()[0].lower() + "@example.com", c))
            for i in range(14):
                food, qty = i * 3 % 10, i % 3 + 1
                price = foods[food][2]
                con.execute("INSERT INTO orders(customer_id,food_id,quantity,price,total,status,order_date) VALUES(?,?,?,?,?,?,?)",
                            (i % 7 + 1, food + 1, qty, price, price * qty, STATUSES[i % 4],
                             str(date.today() - timedelta(days=i % 7))))
    con.close()

def text(v):
    v = v.strip()
    if not v:
        raise ValueError
    return v

def positive(cast):
    def check(v):
        n = cast(v)
        if not 0 < n <= 100000:
            raise ValueError
        return n
    return check

CFG = {
    "food": dict(table="foods", key="f.id",
        sql="SELECT f.*, c.name category FROM foods f JOIN categories c ON c.id=f.category_id",
        search=["f.name", "c.name"], filter="f.category_id",
        fields=dict(name=text, category_id=int, price=positive(float), available=int)),
    "category": dict(table="categories", key="id", sql="SELECT * FROM categories",
        search=["name", "description"], filter=None, fields=dict(name=text, description=text)),
    "customer": dict(table="customers", key="id", sql="SELECT * FROM customers",
        search=["name", "phone", "email", "city"], filter="city",
        fields=dict(name=text, phone=text, email=text, city=text)),
    "order": dict(table="orders", key="o.id",
        sql="""SELECT o.*, c.name customer, f.name food FROM orders o
               JOIN customers c ON c.id=o.customer_id JOIN foods f ON f.id=o.food_id""",
        search=["c.name", "f.name"], filter="o.status",
        fields=dict(customer_id=int, food_id=int, quantity=positive(int), status=text)),
}
KIND = "/<any(food,category,customer,order):kind>"

def can_write(kind):
    return session.get("role") == "admin" or kind in ("customer", "order")

@app.before_request
def guard():
    if request.method == "POST" and request.form.get("_t") != session.get("_t"):
        abort(400)
    if request.endpoint not in ("login", "static") and "user" not in session:
        return redirect(url_for("login"))

@app.context_processor
def token():
    return dict(csrf=session.setdefault("_t", secrets.token_hex(16)))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = q("SELECT * FROM users WHERE username=?", (request.form["username"],))
        if u and check_password_hash(u[0]["password"], request.form["password"]):
            session.clear()
            session.update(user=u[0]["username"], role=u[0]["role"])
            return redirect(url_for("home"))
        flash("Invalid username or password", "danger")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/")
def home():
    return render_template("home.html")

@app.route(KIND)
def view(kind):
    c = CFG[kind]
    s, f = request.args.get("s", "").strip(), request.args.get("f", "")
    where, args = [], []
    if s:
        where.append("(" + " OR ".join(f"{col} LIKE ?" for col in c["search"]) + ")")
        args += [f"%{s}%"] * len(c["search"])
    if f and c["filter"]:
        where.append(f"{c['filter']}=?")
        args.append(f)
    sql = c["sql"] + (" WHERE " + " AND ".join(where) if where else "")
    total = q(f"SELECT COUNT(*) FROM ({sql})", args)[0][0]
    pages = max(1, -(-total // PER_PAGE))
    page = min(max(request.args.get("page", 1, int), 1), pages)
    data = q(f"{sql} ORDER BY {c['key']} DESC LIMIT ? OFFSET ?", args + [PER_PAGE, (page - 1) * PER_PAGE])
    options = []
    if kind == "food":
        options = q("SELECT id,name FROM categories")
    elif kind == "customer":
        options = q("SELECT DISTINCT city, city FROM customers ORDER BY city")
    elif kind == "order":
        options = [(x, x) for x in STATUSES]
    return render_template(f"{kind}_view.html", kind=kind, data=data, s=s, f=f, page=page,
                           pages=pages, total=total, options=options, can=can_write(kind))

@app.route(KIND + "/add", methods=["GET", "POST"])
@app.route(KIND + "/edit/<int:id>", methods=["GET", "POST"])
def form(kind, id=None):
    if not can_write(kind):
        abort(403)
    c, old = CFG[kind], None
    if id:
        found = q(f"SELECT * FROM {c['table']} WHERE id=?", (id,))
        if not found:
            abort(404)
        old = dict(found[0])
    r = old or {}
    if request.method == "POST":
        r = request.form
        try:
            data = {k: cast(r.get(k, "")) for k, cast in c["fields"].items()}
            if kind == "order":
                food = q("SELECT price, available FROM foods WHERE id=?", (data["food_id"],))[0]
                same = old and old["food_id"] == data["food_id"]
                if not same and not food["available"]:
                    raise ValueError
                data["price"] = old["price"] if same else food["price"]
                data["total"] = data["price"] * data["quantity"]
                if not old:
                    data["order_date"] = str(date.today())
            keys = list(data)
            with db():
                if id:
                    db().execute(f"UPDATE {c['table']} SET {','.join(k + '=?' for k in keys)} WHERE id=?",
                                 [*data.values(), id])
                else:
                    db().execute(f"INSERT INTO {c['table']}({','.join(keys)}) VALUES({','.join('?' * len(keys))})",
                                 list(data.values()))
            flash("Record saved successfully", "success")
            return redirect(url_for("view", kind=kind))
        except (ValueError, IndexError, sqlite3.IntegrityError):
            flash("Please check your input (duplicate, invalid or unavailable value).", "danger")
    return render_template(f"{kind}_add.html", kind=kind, r=r, id=id,
        categories=q("SELECT id,name FROM categories"),
        customers=q("SELECT id,name FROM customers ORDER BY name"),
        foods=q("SELECT id, name || ' - ₹' || price FROM foods WHERE available=1 OR id=?",
                (old["food_id"] if old and kind == "order" else 0,)),
        statuses=[(x, x) for x in STATUSES])

@app.post(KIND + "/delete/<int:id>")
def delete(kind, id):
    if not can_write(kind):
        abort(403)
    try:
        with db():
            db().execute(f"DELETE FROM {CFG[kind]['table']} WHERE id=?", (id,))
        flash("Record deleted", "warning")
    except sqlite3.IntegrityError:
        flash("Cannot delete: this record is used by other records.", "danger")
    return redirect(url_for("view", kind=kind))

@app.route("/dashboard")
def dashboard():
    stats = {t.title(): q(f"SELECT COUNT(*) FROM {t}")[0][0] for t in ("foods", "categories", "customers", "orders")}
    stats["Revenue ₹"] = q("SELECT COALESCE(SUM(total),0) FROM orders WHERE status!='Cancelled'")[0][0]
    queries = [
        ("Orders by status", "doughnut", "SELECT status, COUNT(*) FROM orders GROUP BY status"),
        ("Top foods by revenue", "bar", """SELECT f.name, SUM(o.total) FROM orders o JOIN foods f ON f.id=o.food_id
            WHERE status!='Cancelled' GROUP BY f.id ORDER BY 2 DESC LIMIT 5"""),
        ("Foods per category", "pie", """SELECT c.name, COUNT(f.id) FROM categories c
            LEFT JOIN foods f ON f.category_id=c.id GROUP BY c.id"""),
        ("Daily revenue", "line", """SELECT order_date, SUM(total) FROM orders
            WHERE status!='Cancelled' GROUP BY order_date ORDER BY order_date"""),
    ]
    charts = []
    for title, kind, sql in queries:
        rows = q(sql)
        charts.append(dict(title=title, type=kind, labels=[r[0] for r in rows], values=[r[1] for r in rows]))
    return render_template("dashboard.html", stats=stats, charts=charts)

init_db()
if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")