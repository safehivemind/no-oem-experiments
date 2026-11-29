import sys, zipfile, os
src, dst = sys.argv[1], sys.argv[2]
zin = zipfile.ZipFile(src, 'r')
names = sorted(zin.namelist())
zout = zipfile.ZipFile(dst, 'w')
for n in names:
    data = zin.read(n)
    zi = zipfile.ZipInfo(n, date_time=(1980,1,1,0,0,0))  # fixed epoch
    # preserve compression choice (STORE vs DEFLATE) from source
    orig = zin.getinfo(n)
    zi.compress_type = orig.compress_type
    zi.external_attr = orig.external_attr
    zi.create_system = 3
    zout.writestr(zi, data)
zout.close(); zin.close()
