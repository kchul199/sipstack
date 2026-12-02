# 랩용 종료 안내 음성

`farewell-ko.wav`가 있으면 랩의 vbgw-media가 드레인 종료 안내로 쓴다(`-farewell=/assets/farewell-ko.wav`). 없으면 내장 차임.
Mac에서 `tools/make-farewell.sh`로 만든다(PCM 16비트, 모노, 8000 Hz, 15초 이하).
