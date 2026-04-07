from google.cloud import bigquery
client = bigquery.Client(project='npm-vuln-study')
t = client.get_table('bigquery-public-data.deps_dev_v1.PackageVersions')
for f in t.schema:
    if hasattr(f, 'fields') and f.fields:
        print(f'{f.name} RECORD')
        for sf in f.fields:
            print(f'  .{sf.name} {sf.field_type}')
    else:
        print(f'{f.name} {f.field_type}')
