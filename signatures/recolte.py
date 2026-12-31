# Récolte des listes publiques de signatures, entièrement en mémoire : rien de lisible n'est posé
# sur le disque (un antivirus prendrait ces listes pour ce qu'elles décrivent). Écrit un seul
# fichier brouillé : nom et texte de chaque règle, compressés puis brouillés.
import io, json, struct, sys, urllib.request, zipfile, zlib
sys.stdout.reconfigure(encoding='utf-8')
SOURCES = [
    ('reversinglabs', 'reversinglabs/reversinglabs-yara-rules', lambda n: n.startswith('yara/') and n.endswith('.yara')),
    ('elastic', 'elastic/protections-artifacts', lambda n: n.startswith('yara/rules/') and n.endswith('.yar') and n.split('/')[-1].startswith(('Windows_', 'Multi_'))),
]
def get(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'curl/8.0', 'Accept': 'application/vnd.github+json'})
    return urllib.request.urlopen(req, timeout=120).read()
out, notes = io.BytesIO(), []
count = 0
for name, repo, keep in SOURCES:
    info = json.loads(get(f'https://api.github.com/repos/{repo}'))
    branch = info['default_branch']
    sha = json.loads(get(f'https://api.github.com/repos/{repo}/commits/{branch}'))['sha']
    blob = get(f'https://codeload.github.com/{repo}/zip/{sha}')
    z = zipfile.ZipFile(io.BytesIO(blob))
    n = size = 0
    licences = []
    for e in z.infolist():
        inner = e.filename.split('/', 1)[1] if '/' in e.filename else e.filename
        if inner.upper().startswith(('LICENSE', 'NOTICE')) and '/' not in inner:
            licences.append((inner, z.read(e).decode('utf-8', 'replace')))
        if e.is_dir() or not keep(inner):
            continue
        text = z.read(e)
        tag = f'{name}/{inner}'.encode()
        out.write(struct.pack('<I', len(tag))); out.write(tag); out.write(struct.pack('<I', len(text))); out.write(text)
        n += 1; size += len(text)
    count += n
    notes.append({'source': name, 'depot': repo, 'branche': branch, 'commit': sha, 'archive_octets': len(blob), 'regles_fichiers': n, 'texte_octets': size, 'licence': info.get('license', {}) and info['license'].get('spdx_id'), 'fichiers_licence': [l[0] for l in licences]})
    for fn, text in licences:
        open(f'{sys.argv[1]}/LICENCE-{name}-{fn}.txt'.replace('.txt.txt', '.txt'), 'w', encoding='utf-8', newline='\n').write(text)
plain = out.getvalue()
packed = zlib.compress(plain, 9)
veiled = bytes(b ^ 0x5A ^ ((i * 7) & 0xFF) for i, b in enumerate(packed))
open(sys.argv[1] + '/regles.bin', 'wb').write(struct.pack('<4sII', b'OPSG', len(plain), count) + veiled)
json.dump(notes, open(sys.argv[1] + '/sources.json', 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
for n in notes: print(n)
print('fichier :', len(veiled) + 12, 'octets pour', count, 'fichiers de règles,', len(plain), 'octets de texte')
