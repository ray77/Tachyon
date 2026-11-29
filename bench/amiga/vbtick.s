; Tachyon - vertical blank tick counter (interrupt server for INTB_VERTB)
; void vb_server(a1 = is_Data -> ULONG counter)
; A server may use d0/d1/a0/a1/a5/a6; it returns with Z set (d0 = 0) so the
; chain continues to the next server (graphics, timer.device ...).
	xdef	_vb_server
_vb_server:
	addq.l	#1,(a1)
	moveq	#0,d0
	rts
