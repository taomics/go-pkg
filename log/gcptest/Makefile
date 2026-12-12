PROJECT_ID ?=
REGION     ?= asia-northeast1
JOB_NAME   ?= go-pkg-log-gcptest
AR_REPO    ?= cloud-run-source-deploy
IMAGE      ?= $(REGION)-docker.pkg.dev/$(PROJECT_ID)/$(AR_REPO)/$(JOB_NAME)
OUT_JSON   ?=

.PHONY: all check-project deploy run verify cleanup

all: deploy run verify

check-project:
	@if [ -z "$(PROJECT_ID)" ] || [ "$(PROJECT_ID)" = "(unset)" ]; then \
		echo "Error: PROJECT_ID is required (e.g. make PROJECT_ID=your-project)." >&2; \
		exit 1; \
	fi

deploy: check-project
	gcloud builds submit .. \
		--project "$(PROJECT_ID)" \
		--region "$(REGION)" \
		--pack "image=$(IMAGE),env=GOOGLE_BUILDABLE=./gcptest"
	gcloud run jobs deploy "$(JOB_NAME)" \
		--image "$(IMAGE)" \
		--region "$(REGION)" \
		--project "$(PROJECT_ID)" \
		--max-retries=0

run: check-project
	gcloud run jobs execute "$(JOB_NAME)" \
		--region "$(REGION)" \
		--project "$(PROJECT_ID)" \
		--wait

verify: check-project
	PROJECT_ID="$(PROJECT_ID)" REGION="$(REGION)" JOB_NAME="$(JOB_NAME)" OUT_JSON="$(OUT_JSON)" ./verify.sh

cleanup: check-project
	gcloud run jobs delete "$(JOB_NAME)" \
		--region "$(REGION)" \
		--project "$(PROJECT_ID)" \
		--quiet
