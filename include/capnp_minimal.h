#pragma once

#include "common.h"

void capnp_builder_init(capnp_builder_t *b, uint8_t *buf, size_t cap);
int capnp_alloc(capnp_builder_t *b, size_t words);
void capnp_write_struct_ptr(uint8_t *buf, size_t ptr_offset, size_t struct_offset,
                            uint16_t data_words, uint16_t ptr_count);
void capnp_write_list_ptr(uint8_t *buf, size_t ptr_offset, size_t list_offset,
                          uint8_t elem_size, uint32_t count);
int capnp_write_text(capnp_builder_t *b, size_t ptr_offset, const char *text);
int capnp_write_data(capnp_builder_t *b, size_t ptr_offset, const uint8_t *data, size_t len);
size_t capnp_finalize(const capnp_builder_t *b, uint8_t *out, size_t out_cap);

int capnp_read_message(const uint8_t *data, size_t len, capnp_reader_t *r);
int capnp_read_struct_ptr(const capnp_reader_t *r, size_t ptr_offset,
                          size_t *struct_offset, uint16_t *data_words, uint16_t *ptr_count);
const char *capnp_read_text(const capnp_reader_t *r, size_t ptr_offset, size_t *out_len);
const uint8_t *capnp_read_data(const capnp_reader_t *r, size_t ptr_offset, size_t *out_len);
uint16_t capnp_read_uint16(const capnp_reader_t *r, size_t struct_data_offset, size_t byte_offset);
uint32_t capnp_read_uint32(const capnp_reader_t *r, size_t struct_data_offset, size_t byte_offset);
int32_t capnp_read_int32(const capnp_reader_t *r, size_t struct_data_offset, size_t byte_offset);
bool capnp_read_bool(const capnp_reader_t *r, size_t struct_data_offset, size_t byte_offset, int bit);
size_t capnp_wire_message_size(const uint8_t *data, size_t len);

/* Composite (struct) list reader: elem_size 7 with a tag word. Returns the
 * element count and the offset of the first element's data section. */
int capnp_read_struct_list(const capnp_reader_t *r, size_t ptr_offset, size_t *list_offset,
                           uint32_t *count, uint16_t *data_words, uint16_t *ptr_count);
/* Offset of element i's data section within a composite list. */
size_t capnp_struct_list_elem(size_t list_offset, uint32_t i, uint16_t data_words,
                              uint16_t ptr_count);
/* Writer helpers for fixed-width data fields. */
void capnp_write_uint16(uint8_t *buf, size_t offset, uint16_t v);
void capnp_write_uint32(uint8_t *buf, size_t offset, uint32_t v);
void capnp_write_int32(uint8_t *buf, size_t offset, int32_t v);
void capnp_write_uint64(uint8_t *buf, size_t offset, uint64_t v);

