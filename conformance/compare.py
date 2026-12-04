"""Compare typed Makoto public statements with the stock Rust kaigi_zk implementation."""
import argparse
from itertools import product
from pathlib import Path
import random
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
MODULUS = 2**254 + 45560315531419706090280762371685220353
MASK = 2**64 - 1


def cases(stock):
    random_bytes = random.Random(3229762).randbytes
    network, call, host, root = [random_bytes(32) for _ in range(4)]
    def packet(kind, action, sequence, same, segment=0, duration=1, gas=0, outputs=None):
        if outputs is None:
            outputs = [(int.from_bytes(random_bytes(32),"little") % MODULUS).to_bytes(32,"little")
                       for _ in range(3)]
        subject = host if same else host[:-1]+bytes([host[-1]^1])
        return (bytes([kind])+network+call+host+subject+root+
                struct.pack("<QQIQQ",sequence,action,segment,duration,gas)+b"".join(outputs))
    for action, sequence, same in product([0,1,2,3,4,MASK], [0,1,MASK], [False,True]):
        yield packet(0,action,sequence,same),None
    for segment, duration, gas in product([0,2**32-1],[0,1,MASK],[0,MASK]):
        yield packet(1,0,0,True,segment,duration,gas),None
    for kind in (0,1):
        for i in range(3-kind):
            for n in (0,MODULUS-1,MODULUS,2**256-1):
                outputs = [bytes(32)]*3
                outputs[i] = n.to_bytes(32,"little")
                yield packet(kind,0,0,True,outputs=outputs),None
    if stock:
        for kind,name in enumerate(("authorization","usage")):
            column = (stock/f"{name}.inputs").read_bytes()
            words=[column[j:j+32] for j in range(0,len(column),32)]
            def digest(start):
                return b"".join(w[:8] for w in words[start:start+4])
            def value(at):
                return int.from_bytes(words[at],"little")
            network,call,host=digest(0),digest(4),digest(8)
            if kind==0:
                root=digest(18)
                assert digest(12)==host and value(16)==0 and value(17)==0
                data=packet(0,0,0,True,outputs=words[22:25])
            else:
                root=digest(12)
                data=packet(1,0,0,True,value(16),value(17),value(18),words[19:21]+[bytes(32)])
            yield data,b"".join(str(x).encode()+b"," for x in column)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu",type=Path,required=True)
    parser.add_argument("--kaigi-rlib",type=Path,required=True)
    parser.add_argument("--ff-rlib",type=Path,required=True)
    parser.add_argument("--rustc",default="rustc")
    parser.add_argument("--interpreter",type=Path)
    parser.add_argument("--stock",type=Path,help="public columns from the two stock Rust producers")
    args=parser.parse_args()
    records=list(cases(args.stock))
    packet=b"".join(record for record,_ in records)
    with tempfile.TemporaryDirectory(prefix="kaigi-statements-") as tmp:
        oracle=Path(tmp)/"reference"
        subprocess.run([args.rustc,"--edition=2024","-L",f"dependency={args.kaigi_rlib.resolve().parent}",
                         "--extern",f"kaigi_zk={args.kaigi_rlib.resolve()}","--extern",f"ff={args.ff_rlib.resolve()}",
                         HERE/"reference.rs","-o",oracle],check=True)
        expected=subprocess.check_output([oracle],input=packet).splitlines()
        assert len(expected)==len(records)
        for (_,want),actual in zip(records,expected,strict=True):
            if want is not None:
                assert want==actual, "Rust typed statement differs from its original proved column"
        subprocess.run([args.kamotsu,"--package",HERE,"build"],check=True)
        for label,cmd in [("checked native",[HERE/"target/debug/kaigi_statement_vectors"]),
                          ("interpreter",[args.interpreter,HERE] if args.interpreter else
                           [args.kamotsu,"--package",HERE,"run"])]:
            # Keep the ordinary reference interpreter's per-invocation step bound.
            observed=[]
            for off in range(0,len(records),6):
                chunk=b"".join(record for record,_ in records[off:off+6])
                observed.extend(subprocess.check_output(cmd,input=chunk).splitlines())
            assert observed==expected, f"{label} diverged from the typed Rust statement"
            print(f"{label} matched {len(records)} statements, including {sum(bool(x) for x in expected)} accepted columns")


if __name__ == "__main__":
    main()
