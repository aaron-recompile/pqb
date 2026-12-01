// Bitcoin consensus script-experiment harness.
// Reads a JSON job on stdin, runs the real Bitcoin Core script interpreter, prints JSON.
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

class CCoinsViewEmpty : public CCoinsView {
public:
    std::optional<Coin> GetCoin(const COutPoint&) const override { return std::nullopt; }
    std::optional<Coin> PeekCoin(const COutPoint&) const override { return std::nullopt; }
    bool HaveCoin(const COutPoint&) const override { return false; }
    uint256 GetBestBlock() const override { return uint256(); }
    void BatchWrite(CoinsViewCacheCursor&, const uint256&) override {}
    std::vector<uint256> GetHeadBlocks() const override { return {}; }
    size_t EstimateSize() const override { return 0; }
};

#include <iostream>
#include <map>
#include <string>

static const std::map<std::string, script_verify_flags> FLAG_NAMES = {
    {"NONE", SCRIPT_VERIFY_NONE},
    {"P2SH", SCRIPT_VERIFY_P2SH},
    {"STRICTENC", SCRIPT_VERIFY_STRICTENC},
    {"DERSIG", SCRIPT_VERIFY_DERSIG},
    {"LOW_S", SCRIPT_VERIFY_LOW_S},
    {"NULLDUMMY", SCRIPT_VERIFY_NULLDUMMY},
    {"SIGPUSHONLY", SCRIPT_VERIFY_SIGPUSHONLY},
    {"MINIMALDATA", SCRIPT_VERIFY_MINIMALDATA},
    {"DISCOURAGE_UPGRADABLE_NOPS", SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS},
    {"CLEANSTACK", SCRIPT_VERIFY_CLEANSTACK},
    {"CHECKLOCKTIMEVERIFY", SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
    {"CHECKSEQUENCEVERIFY", SCRIPT_VERIFY_CHECKSEQUENCEVERIFY},
    {"WITNESS", SCRIPT_VERIFY_WITNESS},
    {"DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM},
    {"MINIMALIF", SCRIPT_VERIFY_MINIMALIF},
    {"NULLFAIL", SCRIPT_VERIFY_NULLFAIL},
    {"WITNESS_PUBKEYTYPE", SCRIPT_VERIFY_WITNESS_PUBKEYTYPE},
    {"CONST_SCRIPTCODE", SCRIPT_VERIFY_CONST_SCRIPTCODE},
    {"TAPROOT", SCRIPT_VERIFY_TAPROOT},
    {"DISCOURAGE_UPGRADABLE_PUBKEYTYPE", SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE},
    {"DISCOURAGE_OP_SUCCESS", SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS},
    {"DISCOURAGE_UPGRADABLE_TAPROOT_VERSION", SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION},
};

static script_verify_flags ParseFlags(const UniValue& v, script_verify_flags dflt)
{
    if (v.isNull()) return dflt;
    script_verify_flags f = SCRIPT_VERIFY_NONE;
    for (size_t i = 0; i < v.size(); ++i) {
        auto it = FLAG_NAMES.find(v[i].get_str());
        if (it == FLAG_NAMES.end()) throw std::runtime_error("unknown flag " + v[i].get_str());
        f |= it->second;
    }
    return f;
}

static CScript ScriptFromHex(const std::string& h)
{
    auto b = ParseHex(h);
    return CScript(b.begin(), b.end());
}

int main(int argc, char** argv)
{
    ECC_Context ecc;
    std::string input((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    UniValue job;
    if (!job.read(input)) { std::cout << "{\"error\":\"bad json\"}\n"; return 1; }

    UniValue out(UniValue::VOBJ);
    try {
        const std::string cmd = job.exists("cmd") ? job["cmd"].get_str() : "verify";

        // Deserialize transaction
        CMutableTransaction mtx;
        if (job.exists("tx")) {
            if (!DecodeHexTx(mtx, job["tx"].get_str(), false /*try_no_witness*/, true /*try_witness*/)) {
                throw std::runtime_error("bad tx hex");
            }
        }
        const unsigned int nIn = job.exists("nIn") ? (unsigned int)job["nIn"].getInt<int>() : 0;

        // spent outputs
        std::vector<CTxOut> spent;
        if (job.exists("spent")) {
            for (size_t i = 0; i < job["spent"].size(); ++i) {
                const UniValue& s = job["spent"][i];
                spent.emplace_back(CAmount(s["amount"].getInt<int64_t>()), ScriptFromHex(s["spk"].get_str()));
            }
        }

        if (cmd == "verify") {
            const CTransaction tx(mtx);
            script_verify_flags flags = ParseFlags(job["flags"], STANDARD_SCRIPT_VERIFY_FLAGS);
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::vector<CTxOut>(spent), true);
            const CAmount amount = spent.size() > nIn ? spent[nIn].nValue : 0;
            TransactionSignatureChecker checker(&tx, nIn, amount, txdata, MissingDataBehavior::ASSERT_FAIL);
            ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
            const CScript& spk = spent.at(nIn).scriptPubKey;
            bool ok = VerifyScript(tx.vin[nIn].scriptSig, spk,
                                   &tx.vin[nIn].scriptWitness, flags, checker, &serror);
            out.pushKV("ok", ok);
            out.pushKV("error", ScriptErrorString(serror));
            out.pushKV("error_code", (int)serror);
        } else if (cmd == "sighash") {
            // legacy / segwit v0 sighash
            const CTransaction tx(mtx);
            CScript scriptCode = ScriptFromHex(job["scriptCode"].get_str());
            int hashtype = job["hashtype"].getInt<int>();
            std::string sv = job.exists("sigversion") ? job["sigversion"].get_str() : "base";
            SigVersion sigversion = sv == "witness_v0" ? SigVersion::WITNESS_V0 : SigVersion::BASE;
            CAmount amount = job.exists("amount") ? CAmount(job["amount"].getInt<int64_t>()) : 0;
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::vector<CTxOut>(spent), true);
            uint256 h = SignatureHash(scriptCode, tx, nIn, hashtype, amount, sigversion, &txdata);
            out.pushKV("sighash", h.GetHex());
        } else if (cmd == "taproot_sighash") {
            const CTransaction tx(mtx);
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::vector<CTxOut>(spent), true);
            ScriptExecutionData execdata;
            execdata.m_annex_init = true;
            execdata.m_annex_present = false;
            uint8_t hashtype = (uint8_t)job["hashtype"].getInt<int>();
            std::string sv = job.exists("sigversion") ? job["sigversion"].get_str() : "taproot";
            SigVersion sigversion = sv == "tapscript" ? SigVersion::TAPSCRIPT : SigVersion::TAPROOT;
            if (sigversion == SigVersion::TAPSCRIPT) {
                execdata.m_tapleaf_hash_init = true;
                execdata.m_tapleaf_hash = uint256(ParseHex(job["tapleaf_hash"].get_str()));
                execdata.m_codeseparator_pos_init = true;
                execdata.m_codeseparator_pos = job.exists("codesep_pos") ? (uint32_t)job["codesep_pos"].getInt<int64_t>() : 0xFFFFFFFF;
            }
            uint256 h;
            bool ok = SignatureHashSchnorr(h, execdata, tx, nIn, hashtype, sigversion, txdata, MissingDataBehavior::FAIL);
            out.pushKV("ok", ok);
            out.pushKV("sighash", h.GetHex());
        } else if (cmd == "standard") {
            const CTransaction tx(mtx);
            std::string reason;
            bool isstd = IsStandardTx(tx, MAX_OP_RETURN_RELAY, true, CFeeRate{DUST_RELAY_TX_FEE}, reason);
            out.pushKV("is_standard", isstd);
            out.pushKV("reason", reason);
            CCoinsViewEmpty dummy;
            CCoinsViewCache view(&dummy);
            for (size_t i = 0; i < tx.vin.size() && i < spent.size(); ++i) {
                Coin coin(spent[i], 1, false);
                view.AddCoin(tx.vin[i].prevout, std::move(coin), false);
            }
            out.pushKV("witness_standard", IsWitnessStandard(tx, view));
        } else if (cmd == "decode_script") {
            CScript s = ScriptFromHex(job["script"].get_str());
            out.pushKV("asm", ScriptToAsmStr(s));
            out.pushKV("size", (int)s.size());
            out.pushKV("sigops_accurate", (int)s.GetSigOpCount(true));
            out.pushKV("sigops_inaccurate", (int)s.GetSigOpCount(false));
            out.pushKV("is_push_only", s.IsPushOnly());
        } else if (cmd == "flags") {
            UniValue m(UniValue::VOBJ);
            for (const auto& [k, v] : FLAG_NAMES) m.pushKV(k, (uint64_t)v.as_int());
            out.pushKV("flag_bits", m);
            out.pushKV("STANDARD", (uint64_t)STANDARD_SCRIPT_VERIFY_FLAGS.as_int());
            out.pushKV("MANDATORY", (uint64_t)MANDATORY_SCRIPT_VERIFY_FLAGS.as_int());
        } else {
            throw std::runtime_error("unknown cmd " + cmd);
        }
    } catch (const std::exception& e) {
        out.pushKV("exception", e.what());
    }
    std::cout << out.write() << std::endl;
    return 0;
}
