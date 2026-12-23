// Biblioteca inerte do ataque `dyld_injection` (só laboratório, só simulador): não exporta nada e não faz nada ao carregar.
// O runner a injeta com DYLD_INSERT_LIBRARIES; a presença da imagem no processo é o que prova que o ataque aconteceu.
__attribute__((visibility("default"))) int sentomaru_rasp_inert_marker = 0;
