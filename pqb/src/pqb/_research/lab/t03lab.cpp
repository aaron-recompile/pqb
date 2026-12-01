// Track-03 harness: opcode/stack instrumentation on top of Core's real interpreter.
#include <consensus/amount.h>
#include <core_io.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/solver.h>
#include <streams.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <coins.h>
#include <policy/feerate.h>
#include <iostream>
#include <map>
#include <string>

static const std::map<std::string, script_verify_flags> FLAG_NAMES = {
    {"NONE", SCRIPT_VERIFY_NONE}, {"P2SH", SCRIPT_VERIFY_P2SH},
    {"STRICTENC", SCRIPT_VERIFY_STRICTENC}, {"DERSIG", SCRIPT_VERIFY_DERSIG},
    {"LOW_S", SCRIPT_VERIFY_LOW_S}, {"NULLDUMMY", SCRIPT_VERIFY_NULLDUMMY},
    {"SIGPUSHONLY", SCRIPT_VERIFY_SIGPUSHONLY}, {"MINIMALDATA", SCRIPT_VERIFY_MINIMALDATA},
    {"DISCOURAGE_UPGRADABLE_NOPS", SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS},
    {"CLEANSTACK", SCRIPT_VERIFY_CLEANSTACK},
    {"CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
    {"CHECKSEQUENCEVERIFY", SCRIPT_VERIFY_CHECKSEQUENCEVERIFY},
    {"WITNESS", SCRIPT_VERIFY_WITNESS},
    {"MINIMALIF", SCRIPT_VERIFY_MINIMALIF}, {"NULLFAIL", SCRIPT_VERIFY_NULLFAIL},
    {"WITNESS_PUBKEYTYPE", SCRIPT_VERIFY_WITNESS_PUBKEYTYPE},
    {"CONST_SCRIPTCODE", SCRIPT_VERIFY_CONST_SCRIPTCODE},
    {"TAPROOT", SCRIPT_VERIFY_TAPROOT},
};
static script_verify_flags ParseFlags(const UniValue& v, script_verify_flags dflt){
    if (v.isNull()) return dflt;
    script_verify_flags f = SCRIPT_VERIFY_NONE;
    for (size_t i=0;i<v.size();++i){ auto it=FLAG_NAMES.find(v[i].get_str());
        if(it==FLAG_NAMES.end()) throw std::runtime_error("unknown flag "+v[i].get_str());
        f |= it->second; }
    return f;
}
static CScript ScriptFromHex(const std::string& h){ auto b=ParseHex(h); return CScript(b.begin(),b.end()); }

// static non-push opcode count, same predicate as interpreter.cpp:462  (opcode > OP_16)
static void CountOps(const CScript& s, int& nonpush, std::map<std::string,int>& hist,
                     int& cms_static_keys, bool& cms_dynamic_unknown)
{
    CScript::const_iterator pc = s.begin();
    opcodetype op; std::vector<unsigned char> data;
    opcodetype lastop = OP_INVALIDOPCODE;
    nonpush = 0; cms_static_keys = 0; cms_dynamic_unknown = false;
    while (s.GetOp(pc, op, data)) {
        if (op > OP_16) { nonpush++; hist[GetOpName(op)]++; }
        if (op == OP_CHECKMULTISIG || op == OP_CHECKMULTISIGVERIFY) {
            if (lastop >= OP_1 && lastop <= OP_16) cms_static_keys += (int)lastop - (int)(OP_1-1);
            else cms_dynamic_unknown = true;
        }
        lastop = op;
    }
}

int main(int argc, char** argv)
{
    ECC_Context ecc;
    std::string input((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    UniValue job; if(!job.read(input)){ std::cout<<"{\"error\":\"bad json\"}\n"; return 1; }
    UniValue out(UniValue::VOBJ);
    try {
        const std::string cmd = job.exists("cmd") ? job["cmd"].get_str() : "run";
        CMutableTransaction mtx;
        if (job.exists("tx")) { if(!DecodeHexTx(mtx, job["tx"].get_str(), false, true)) throw std::runtime_error("bad tx hex"); }
        const unsigned int nIn = job.exists("nIn") ? (unsigned int)job["nIn"].getInt<int>() : 0;
        std::vector<CTxOut> spent;
        if (job.exists("spent")) for (size_t i=0;i<job["spent"].size();++i){ const UniValue& s=job["spent"][i];
            spent.emplace_back(CAmount(s["amount"].getInt<int64_t>()), ScriptFromHex(s["spk"].get_str())); }

        if (cmd == "run") {
            const CTransaction tx(mtx);
            script_verify_flags flags = ParseFlags(job["flags"], MANDATORY_SCRIPT_VERIFY_FLAGS);
            PrecomputedTransactionData txdata; txdata.Init(tx, std::vector<CTxOut>(spent), true);
            const CAmount amount = spent.size()>nIn ? spent[nIn].nValue : 0;
            TransactionSignatureChecker checker(&tx, nIn, amount, txdata, MissingDataBehavior::ASSERT_FAIL);
            ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
            const CScript& spk = spent.at(nIn).scriptPubKey;
            std::vector<std::vector<unsigned char>> stack;
            bool ok1 = EvalScript(stack, tx.vin[nIn].scriptSig, flags, checker, SigVersion::BASE, &serror);
            out.pushKV("scriptSig_ok", ok1);
            out.pushKV("stack_after_sig", (int)stack.size());
            bool ok2 = false;
            if (ok1) ok2 = EvalScript(stack, spk, flags, checker, SigVersion::BASE, &serror);
            out.pushKV("ok", ok2);
            out.pushKV("error", ScriptErrorString(serror));
            out.pushKV("stack_size", (int)stack.size());
            int ndump = job.exists("dump") ? job["dump"].getInt<int>() : 8;
            UniValue arr(UniValue::VARR);
            for (int i=0;i<ndump && i<(int)stack.size(); ++i) arr.push_back(HexStr(stack[stack.size()-1-i]));
            out.pushKV("top", arr);
            // full verify too
            ScriptError se2 = SCRIPT_ERR_UNKNOWN_ERROR;
            bool vok = VerifyScript(tx.vin[nIn].scriptSig, spk, &tx.vin[nIn].scriptWitness, flags, checker, &se2);
            out.pushKV("verify_ok", vok);
            out.pushKV("verify_error", ScriptErrorString(se2));
        } else if (cmd == "opcount") {
            CScript s = ScriptFromHex(job["script"].get_str());
            int np, cms; bool unk; std::map<std::string,int> hist;
            CountOps(s, np, hist, cms, unk);
            out.pushKV("size", (int)s.size());
            out.pushKV("nonpush_static", np);
            out.pushKV("checkmultisig_key_surcharge", cms);
            out.pushKV("dynamic_keycount_present", unk);
            out.pushKV("total_opcount", np + cms);
            UniValue h(UniValue::VOBJ); for (auto&[k,v]:hist) h.pushKV(k,v);
            out.pushKV("hist", h);
        } else if (cmd == "fad") {
            CScript s = ScriptFromHex(job["script"].get_str());
            int total = 0;
            for (size_t i=0;i<job["values"].size();++i) {
                auto v = ParseHex(job["values"][i].get_str());
                total += FindAndDelete(s, CScript() << v);
            }
            out.pushKV("found", total);
            out.pushKV("result", HexStr(s));
            out.pushKV("size", (int)s.size());
        } else throw std::runtime_error("unknown cmd "+cmd);
    } catch (const std::exception& e) { out.pushKV("exception", e.what()); }
    std::cout << out.write() << std::endl;
    return 0;
}
