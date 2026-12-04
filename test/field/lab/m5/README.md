# M5 랩 설정 파일

- `regs.json`: LAB_M5=1 의 vbgw 등록(`-register`). Asterisk 는 비밀번호 없이 받는다(트렁크 endpoint 가 IP 로 식별되므로). 401 경로는 스모크 `vbgw_register.py` 가 본다.
- `sbc.json`: LAB_M5=1 의 트렁크 프로파일(`asterisk`).
- `hide-sbc.json`, `hide.key`: LAB_HIDE=1 의 sipproxy 규칙과 은닉 키. `hide.key` 는 up.sh 가 처음 한 번 만든다(0600).
- `flap.sh`: vbgw 를 망에서 잠깐 떼었다 붙여 재등록을 본다.
