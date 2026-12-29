import os, time, csv, io, sqlite3, re, secrets, json, hmac, zipfile, unicodedata, threading
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from starlette.applications import Starlette
from starlette.responses import Response, JSONResponse
from starlette.routing import Route
from starlette.concurrency import run_in_threadpool

root = Path(__file__).parent
password = os.environ['ADMIN_PASSWORD'].encode()
assert len(password)>=20
key = bytes.fromhex(os.environ['RESULTS_KEY'])
cipher = AESGCM(key)
dbfile = Path(os.environ.get('RESULTS_DIR','/data'))/'portal.db'
with closing(sqlite3.connect(dbfile)) as db:
    db.executescript('''PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS results (
    ident BLOB PRIMARY KEY, lookup BLOB UNIQUE, yr TEXT, stage TEXT, data BLOB, rev INTEGER);
    CREATE INDEX IF NOT EXISTS coverage ON results(yr,stage);
    ''')
fields='السنة|المرحلة|الدور|المحافظة|المديرية|الرقم الامتحاني|الاسم|المدرسة|النتيجة|الفرع|المنطقة|المعدل|المجموع|الإسلامية|العربية|الإنكليزية|الرياضيات|العلوم|الاجتماعيات|الفيزياء|الكيمياء|الأحياء|التاريخ|الجغرافية|الاقتصاد|الفرنسية|الكردية'.split('|')
levels=['السادس الابتدائي','الثالث المتوسط','السادس الإعدادي','الجامعة']
class Invalid(Exception): pass
def norm(s):
    s=unicodedata.normalize('NFKC',s).translate(str.maketrans('أإآى٠١٢٣٤٥٦٧٨٩','اااي0123456789'))
    return re.sub(r'[ـً-ْ\s\u200e\u200f]','',s).casefold()
def tag(scope,parts):
    return hmac.digest(key,json.dumps([scope,*parts]).encode(),'sha256')
def encrypt(row,uid):
    nonce=os.urandom(12)
    return nonce+cipher.encrypt(nonce,json.dumps(row,ensure_ascii=False).encode(),uid)
def decrypt(data,uid):
    return json.loads(cipher.decrypt(data[:12],data[12:],uid))
def validate(raw):
    if not isinstance(raw,dict) or set(raw)-set(fields): raise Invalid('تأكد من أسماء الأعمدة في القالب')
    row={k:str(raw.get(k,'')).strip() for k in fields}
    if any(not norm(row[k]) for k in fields[:9]): raise Invalid('أكمل الحقول التسعة الأولى')
    if any(len(v)>150 or v.startswith(('=','+','-','@')) or '\x00' in v for v in row.values()): raise Invalid('قيمة غير مقبولة')
    row['السنة']=norm(row['السنة'])
    if not re.fullmatch('20(1[7-9]|2[0-6])',row['السنة']): raise Invalid('السنة المطلوبة بين 2017 و2026')
    row['المرحلة']=next((x for x in levels if norm(x)==norm(row['المرحلة'])),None)
    if not row['المرحلة']: raise Invalid('اختر المرحلة حسب القالب')
    if len(norm(row['الاسم']))<4: raise Invalid('أدخل الاسم الكامل')
    for k in fields[11:]:
        v=norm(row[k]).replace('٫','.').replace(',','.')
        if not v or v in ['غائب','معفى','محجوب','مؤجل','مكمل']:continue
        if not re.fullmatch(r'\d{1,4}(\.\d{1,5})?',v) or float(v)>(3000 if k=='المجموع' else 110 if k=='المعدل' else 100):raise Invalid('تحقق من '+k)
    return {k:v for k,v in row.items() if v}
def uid(row):return tag('id',[norm(row[k]) for k in fields[:6]])
def parse(data,kind):
    stream=io.BytesIO(data)
    if kind=='csv':
        s=data.decode('utf-8-sig')
        tables=[csv.reader(io.StringIO(s),delimiter=';' if ';' in s.splitlines()[0] else ',')]
    elif kind=='xlsx':
        import openpyxl
        with zipfile.ZipFile(stream) as z:
            if sum(x.file_size for x in z.infolist())>32000000:raise Invalid('حجم الكشف كبير')
        book=openpyxl.load_workbook(stream,read_only=True,keep_links=False)
        if len(book.worksheets)!=1:raise Invalid('استخدم ورقة عمل واحدة لكل ملف')
        ws=book.active
        if (ws.max_column or 0)>50 or (ws.max_row or 0)>2001: raise Invalid('تجاوزت حدود الورقة')
        tables=[ws.values]
    elif kind=='pdf':
        import pdfplumber
        with pdfplumber.open(stream) as pdf:
            if len(pdf.pages)>50:raise Invalid('الحد 50 صفحة')
            tables=[]
            for page in pdf.pages:
                found=page.extract_tables()
                if not found:raise Invalid('يلزم جدول نصي بحدود واضحة وعناوين في كل صفحة')
                tables.extend(found)
    else:raise Invalid('الصيغ المقبولة CSV وXLSX وPDF')
    rows=[]
    for table in tables:
        it=iter(table)
        head=[str(v or '').strip() for v in next(it)]
        keys={norm(k):k for k in fields}
        reverse=kind=='pdf' and norm('الاسم'[::-1]) in [norm(k) for k in head]
        if reverse:head=[x[::-1] for x in head]
        head=[keys.get(norm(k),k) for k in head]
        if set(head)-set(fields) or set(fields[:9])-set(head) or len(set(head))!=len(head):raise Invalid('عناوين الأعمدة لا تطابق القالب')
        for line in it:
            if not any(str(v or '').strip() for v in line):continue
            if len(line)!=len(head):raise Invalid('عدد الحقول غير مطابق')
            vals=['' if x is None else str(x).strip() for x in line]
            if reverse:vals=[x[::-1] if re.search('[ء-ي]',x) else x for x in vals]
            try:rows.append(validate(dict(zip(head,vals))))
            except Invalid as e:raise Invalid(f'سجل {len(rows)+1} • {e}')
            if len(rows)>2000:raise Invalid('الحد 2000 سجل لكل دفعة')
    if not rows:raise Invalid('الملف فارغ')
    return rows

def operation(action,p):
    with closing(sqlite3.connect(dbfile,timeout=12)) as db, db:
        if action=='summary':
            return db.execute('SELECT yr,stage,count(*) FROM results GROUP BY yr,stage ORDER BY yr DESC').fetchall()
        if action=='result':
            lookup=tag('student',[norm(p['name']),p['code'].strip().upper()])
            r=db.execute('SELECT ident,data FROM results WHERE lookup=?',(lookup,)).fetchone()
            if not r:raise Invalid('تعذّر مطابقة الاسم والرمز. تأكد من البيانات أو راجع المدرسة.')
            return decrypt(r[1],r[0])
        if action=='get':
            k=uid(p)
            r=db.execute('SELECT data,rev FROM results WHERE ident=?',(k,)).fetchone()
            if not r:raise Invalid('لم يُعثر على السجل بهذه الحقول')
            return dict(row=decrypt(r[0],k),rev=r[1],id=k.hex())
        if action not in ['create','edit']: raise Invalid('طلب غير صالح')
        rows=p['rows']
        if not 1<=len(rows)<=2000 or action=='edit' and len(rows)!=1:raise Invalid('راجع عدد السجلات')
        codes=[]
        db.execute('BEGIN IMMEDIATE')
        for idx,raw in enumerate(rows,1):
            row=validate(raw)
            k=uid(row)
            code=secrets.token_hex(8).upper()
            args=(k,tag('student',[norm(row['الاسم']),code]),row['السنة'],row['المرحلة'],encrypt(row,k))
            try:
                if action=='create':db.execute('INSERT INTO results VALUES(?,?,?,?,?,1)',args)
                else:
                    if not db.execute('UPDATE results SET ident=?,lookup=?,yr=?,stage=?,data=?,rev=rev+1 WHERE ident=? AND rev=?',args+(bytes.fromhex(p['id']),int(p['rev']))).rowcount:raise Invalid('تغيرت النسخة، أعد فتح السجل')
            except sqlite3.IntegrityError:raise Invalid(f'تكرار في السجل {idx}، لم تحفظ الدفعة')
            codes.append([row['الرقم الامتحاني'],row['الاسم'],row['المديرية'],row['السنة'],row['الدور'],code])
        return codes
sessions={}
limits={}
lock=threading.Lock()
def admit(ip,path):
    now=time.monotonic()
    with lock:
        for table in (sessions,limits):
            if len(table)>5000:table.clear()
        key=(ip,path)
        until,n=limits.get(key,(0,0))
        if now>=until:until,n=now+60,0
        limits[key]=(until,n+1)
        return n<(10 if path=='login' else 40)
async def endpoint(req):
    action=req.path_params['action']
    if req.headers.get('x-portal')!='1':return JSONResponse({},403)
    ip=req.headers.get('x-real-ip') or (req.client.host if req.client else 'local')
    if not admit(ip,action):return JSONResponse({'error':'انتظر دقيقة ثم حاول مجدداً'},429)
    token=req.headers.get('authorization','')
    if action not in ['login','result','summary'] and sessions.get(token,0)<=time.monotonic():return JSONResponse({'error':'سجّل الدخول مجدداً'},401)
    try:
        data=bytearray()
        async for chunk in req.stream():
            data.extend(chunk)
            if len(data)>(8000000 if action in ['create','preview'] else 16000):raise Invalid('الحد الأقصى 8 ميغابايت')
        if action=='preview':
            return JSONResponse(await run_in_threadpool(parse,bytes(data),req.headers['x-format']))
        p=json.loads(data)
        if action=='login':
            if not hmac.compare_digest(password,p['password'].encode()):raise Invalid('تعذّر الدخول')
            t=secrets.token_urlsafe(32)
            sessions[t]=time.monotonic()+1800
            return JSONResponse({'token':t})
        if action=='logout':
            sessions.pop(token,None)
            return JSONResponse({})
        return JSONResponse(await run_in_threadpool(operation,action,p))
    except Invalid as e:return JSONResponse({'error':str(e)},400)
    except Exception:return JSONResponse({'error':'تعذرت معالجة الطلب. تحقق من الصيغة والحقول.'},400)

async def page(req):
    path=req.url.path
    if path=='/health':
        operation('summary',{})
        return Response('ok')
    if path=='/schema':return JSONResponse(dict(fields=fields,levels=levels))
    if path=='/template.csv':return Response(("\ufeff"+','.join(fields)+'\r\n').encode(),media_type='text/csv',headers={'Content-Disposition':'attachment; filename=results.csv'})
    file={'/':'index.html','/admin':'admin.html','/archive':'archive.html','/ui.css':'ui.css'}[path]
    return Response((root/file).read_bytes(),media_type='text/css' if file.endswith('css') else 'text/html')
api=Starlette(routes=[Route('/api/{action}',endpoint,methods=['POST'])]+[Route(x,page) for x in ['/','/admin','/archive','/health','/schema','/template.csv','/ui.css']])
from starlette.middleware.base import BaseHTTPMiddleware
async def protect(req,call_next):
    res=await call_next(req)
    res.headers.update({'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"})
    return res
api.add_middleware(BaseHTTPMiddleware,dispatch=protect)
