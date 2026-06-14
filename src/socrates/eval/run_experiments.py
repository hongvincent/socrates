"""Run all detectors under the unsupervised protocol and emit metrics + plots.

Protocol: train on NORMAL sessions only; set each detector's threshold at a
fixed ~1% false-positive rate on training-normal scores; evaluate on held-out
normal + all anomalies. Reports overall P/R/F1/ROC-AUC and recall per attack
family and per scenario, exposing which attacks each detector can and cannot see.
The headline detector is an ensemble of a count detector + the sequence model.
"""
from __future__ import annotations
import os, sys, json
import numpy as np
sys.path.insert(0, "src")
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (precision_recall_fscore_support, roc_auc_score,
                             precision_recall_curve)
from socrates.detect.features import load_sequences, count_matrix, split_normal_only
from socrates.detect.baselines import (PCAResidualDetector, IForestDetector,
                                       CountZScoreDetector)
from socrates.detect.deeplog import NGramPredictor, MLPPredictor, SequenceDetector

SIG = {"sql_injection","data_exfil","persistence","priv_esc"}
BEH = {"brute_force","token_before_auth","access_before_token"}
def family_of(sc): return "signature" if sc in SIG else ("behavioral" if sc in BEH else "normal")

def evaluate(name, train_scores, test_scores, y_test, scen_test, fpr=0.01):
    thr = np.quantile(train_scores, 1 - fpr)
    pred = (test_scores > thr).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_test, pred, average="binary", zero_division=0)
    auc = roc_auc_score(y_test, test_scores)
    tn = y_test == 0
    fam = {f: float(pred[np.array([family_of(s)==f for s in scen_test])].mean())
           for f in ("signature","behavioral")}
    scn = {s: float(pred[np.array([x==s for x in scen_test])].mean()) for s in sorted(SIG|BEH)}
    return dict(detector=name, precision=p, recall=r, f1=f1, roc_auc=auc,
                threshold=float(thr), test_fpr=float(pred[tn].mean()),
                family_recall=fam, scenario_recall=scn, _pred=pred, _scores=test_scores)

def main():
    sids, seqs, y, scen, vocab = load_sequences()
    X = count_matrix(seqs, vocab)
    tr, te = split_normal_only(y, seed=42, test_normal_frac=0.3)
    y_te = y[te]; scen_te = [scen[i] for i in te]
    seqs_tr = [seqs[i] for i in tr]; seqs_te = [seqs[i] for i in te]
    print(f"vocab={len(vocab)} train_normal={len(tr)} test={len(te)} test_anom={int(y_te.sum())}\n")

    R = []
    czs = CountZScoreDetector().fit(X[tr]); R.append(evaluate("CountZScore", czs.score(X[tr]), czs.score(X[te]), y_te, scen_te))
    pca = PCAResidualDetector(0.95).fit(X[tr]); R.append(evaluate("PCA-residual", pca.score(X[tr]), pca.score(X[te]), y_te, scen_te))
    ifo = IForestDetector().fit(X[tr]); R.append(evaluate("IsolationForest", ifo.score(X[tr]), ifo.score(X[te]), y_te, scen_te))
    ng = SequenceDetector(NGramPredictor(h=3, g=3)).fit(seqs_tr, vocab); R.append(evaluate("DeepLog-NGram", ng.score(seqs_tr), ng.score(seqs_te), y_te, scen_te))
    mlp = SequenceDetector(MLPPredictor(h=3, g=3, max_iter=60)).fit(seqs_tr, vocab); R.append(evaluate("DeepLog-MLP", mlp.score(seqs_tr), mlp.score(seqs_te), y_te, scen_te))

    # ensemble: CountZScore (signature+frequency) OR DeepLog-NGram (order)
    cz_pred = R[0]["_pred"]; ng_pred = R[3]["_pred"]
    ens_pred = ((cz_pred + ng_pred) > 0).astype(int)
    p,r,f1,_ = precision_recall_fscore_support(y_te, ens_pred, average="binary", zero_division=0)
    R.append(dict(detector="Ensemble(Count|Seq)", precision=p, recall=r, f1=f1, roc_auc=float("nan"),
                  threshold=None, test_fpr=float(ens_pred[y_te==0].mean()),
                  family_recall={f: float(ens_pred[np.array([family_of(s)==f for s in scen_te])].mean()) for f in ("signature","behavioral")},
                  scenario_recall={s: float(ens_pred[np.array([x==s for x in scen_te])].mean()) for s in sorted(SIG|BEH)},
                  _pred=ens_pred, _scores=None))

    print(f"{'detector':20s} {'P':>6} {'R':>6} {'F1':>6} {'AUC':>6} {'FPR':>6}")
    for d in R:
        auc = "  -  " if d['roc_auc']!=d['roc_auc'] else f"{d['roc_auc']:.3f}"
        print(f"{d['detector']:20s} {d['precision']:.3f} {d['recall']:.3f} {d['f1']:.3f} {auc:>6} {d['test_fpr']:.3f}")
    print("\nRecall by family:")
    for d in R:
        fr=d['family_recall']; print(f"  {d['detector']:20s} signature={fr['signature']:.3f}  behavioral={fr['behavioral']:.3f}")
    print("\nRecall by scenario:")
    scns=['sql_injection','data_exfil','persistence','priv_esc','brute_force','token_before_auth','access_before_token']
    print(f"  {'detector':20s}"+''.join(f"{s[:10]:>12}" for s in scns))
    for d in R:
        print(f"  {d['detector']:20s}"+''.join(f"{d['scenario_recall'][s]:>12.2f}" for s in scns))

    os.makedirs("results", exist_ok=True)
    clean=[{k:v for k,v in d.items() if not k.startswith('_')} for d in R]
    json.dump(clean, open("results/metrics.json","w"), indent=2)
    import csv as _csv
    with open("results/comparison.csv","w",newline="") as f:
        w=_csv.writer(f); w.writerow(["detector","precision","recall","f1","roc_auc","test_fpr"])
        for d in clean:
            w.writerow([d["detector"],f"{d['precision']:.4f}",f"{d['recall']:.4f}",f"{d['f1']:.4f}",
                        "" if d['roc_auc']!=d['roc_auc'] else f"{d['roc_auc']:.4f}",f"{d['test_fpr']:.4f}"])

    plt.figure(figsize=(6,5))
    for d in R:
        if d["_scores"] is None: continue
        pr,rc,_=precision_recall_curve(y_te,d["_scores"]); plt.plot(rc,pr,label=f"{d['detector']} (AUC={d['roc_auc']:.3f})")
    plt.xlabel("Recall"); plt.ylabel("Precision"); plt.title("Precision-Recall by detector")
    plt.legend(fontsize=8); plt.grid(alpha=0.3); plt.tight_layout(); plt.savefig("results/pr_curves.png",dpi=130); plt.close()

    scns2=['sql_injection','data_exfil','persistence','priv_esc','brute_force','token_before_auth','access_before_token']
    x=np.arange(len(scns2)); w=0.14
    plt.figure(figsize=(11,5))
    for k,d in enumerate(R):
        plt.bar(x+(k-2.5)*w,[d["scenario_recall"][s] for s in scns2],w,label=d["detector"])
    plt.xticks(x,scns2,rotation=25,ha="right",fontsize=8); plt.ylabel("Recall"); plt.ylim(0,1.08)
    plt.title("Per-scenario recall: count-based vs sequence vs ensemble")
    plt.axvline(3.5,color="k",ls="--",alpha=0.4)
    plt.text(1.5,1.03,"SIGNATURE (novel templates)",ha="center",fontsize=9,color="gray")
    plt.text(5.5,1.03,"BEHAVIORAL (order/frequency)",ha="center",fontsize=9,color="gray")
    plt.legend(fontsize=7,ncol=3); plt.grid(axis="y",alpha=0.3); plt.tight_layout()
    plt.savefig("results/recall_by_scenario.png",dpi=130); plt.close()
    print("\nsaved results/{metrics.json,comparison.csv,pr_curves.png,recall_by_scenario.png}")

if __name__=="__main__": main()
