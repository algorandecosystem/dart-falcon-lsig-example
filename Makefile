BIN := falcondart
FALCON_SRC := /tmp/algorand-falcon
CC ?= gcc

.PHONY: generate send generate-falcon send-falcon run build build-native test analyze fmt clean

lib/native/libfalcon_det.so:
	@echo "Cloning algorand/falcon (depth=1)..."
	@[ -d $(FALCON_SRC) ] || git clone --depth=1 https://github.com/algorand/falcon $(FALCON_SRC)
	@echo "Building libfalcon_det.so (FALCON_FPEMU=1, no FMA/AVX2)..."
	@$(CC) -DFALCON_FPEMU=1 -DFALCON_FMA=0 -DFALCON_AVX2=0 \
		-O2 -fPIC -shared -Wl,-z,now -Wl,-z,relro \
		-I$(FALCON_SRC) \
		-o lib/native/libfalcon_det.so \
		$(FALCON_SRC)/codec.c $(FALCON_SRC)/common.c $(FALCON_SRC)/deterministic.c \
		$(FALCON_SRC)/fft.c $(FALCON_SRC)/fpr.c $(FALCON_SRC)/keygen.c \
		$(FALCON_SRC)/rng.c $(FALCON_SRC)/shake.c $(FALCON_SRC)/sign.c \
		$(FALCON_SRC)/vrfy.c $(FALCON_SRC)/falcon.c \
		lib/native/falcon_wrapper.c
	@echo "Built lib/native/libfalcon_det.so"

build-native: lib/native/libfalcon_det.so

#generate:
#	dart run bin/$(BIN).dart generate

send:
	dart run bin/$(BIN).dart send

#generate-falcon:
#	dart run bin/$(BIN).dart generate-falcon

send-falcon: lib/native/libfalcon_det.so
	dart run bin/$(BIN).dart send-falcon

run:
	dart run bin/$(BIN).dart $(ARGS)

build:
	dart compile exe bin/$(BIN).dart -o $(BIN)

test:
	dart test

analyze:
	dart analyze

fmt:
	dart format .

clean:
	rm -f $(BIN)
