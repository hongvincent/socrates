# SOCRATES — LLM 기반 SOC 코파일럿 (이상탐지 + 자동 트리아지)

> 보안 로그의 이상을 **머신러닝으로 탐지**하고, 그 결과를 **LLM이 MITRE ATT&CK
> 근거와 함께 설명**(심각도·보강정보·대응 플레이북)해 raw 알럿을 분석가가 바로
> 조사할 수 있는 형태로 바꿔주는 시스템. 완전 오프라인(에어갭) 또는
> Amazon Bedrock / OpenAI 백엔드로 동작.

채용 공고가 요구하는 교집합 — **보안 로그에 대한 ML 위협/이상탐지(알고리즘 개발)**
와 **LLM/에이전트 엔지니어링**의 결합 — 을 집중 증명하기 위해 제작.

## 핵심 인사이트
카운트 기반 탐지기는 새로운 로그 시그니처(SQLi, 유출 연결)는 잘 잡지만, 정상 로그를
**비정상 순서**로 재배열한 공격(로그인 전 토큰 발급, 토큰 없는 자원 접근)에는 구조적으로
취약합니다. 시퀀스 모델은 그 반대(순서 공격은 잡지만 무차별 대입 같은 빈도 공격을 놓침).
SOCRATES는 이를 **재현 가능한 수치**로 보이고, 둘을 결합한 앙상블로 7개 공격 유형을
모두 커버합니다(F1 0.978, FPR 1.8%).

## 결과 요약
- 합성 벤치마크: 세션 10,050개 / 로그 약 142k줄, 공격 7종.
- 비지도 프로토콜(정상만 학습, FPR 1%로 임계값 고정).
- 앙상블(Count|Seq): Precision 0.956 · Recall 1.000 · F1 0.978.
- 트리아지: 탐지된 공격을 MITRE 기법으로 매핑(오프라인 추론기 기준 100% 매핑).

## 빠른 실행
```bash
pip install -r requirements.txt
make all                                   # 생성→파싱→학습/평가
python3 src/socrates/copilot/pipeline.py   # 트리아지 알럿 생성
uvicorn socrates.serve.app:app --app-dir src   # REST API
```

## 구조
- `data/` 합성 로그 생성 + Drain 템플릿 파싱
- `detect/` CountZScore·PCA·IForest(카운트) / DeepLog n-gram·MLP(시퀀스) / 앙상블
- `copilot/` ATT&CK 지식베이스 + RAG, LLM 백엔드(Bedrock/OpenAI/mock), 에이전트 도구, 트리아지
- `serve/` 로드원스 추론 서비스 + FastAPI
- `eval/` 실험 러너 + 트리아지 평가

상세 설계·한계·로드맵은 영문 `README.md` 참조.
