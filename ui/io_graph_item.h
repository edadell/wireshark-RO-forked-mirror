/** @file
 *
 * Definitions and functions for I/O graph items
 *
 * Copied from gtk/io_stat.c, (c) 2002 Ronnie Sahlberg
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __IO_GRAPH_ITEM_H__
#define __IO_GRAPH_ITEM_H__

#include <epan/cfile.h>
#include <wsutil/ws_assert.h>

#include <epan/epan_dissect.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @brief Selects the Y-axis value unit or aggregate calculation mode for an I/O graph plot.
 *
 * The most basic units are packet volumetric indicators (Packets, Bytes, Bits),
 * then come the aggregate calculation which are either some field calculated volumetric
 * indicators (Sum, Count Frames/Fields, Throughput), or the more elaborated, calculated,
 * field indicators (Max, Min, Avg, Load, Shannon/Distinct).
 * This list is maintained in no particular order, but typically new entries are just appended.
 *
 */
typedef enum {
    IOG_ITEM_UNIT_FIRST,                                    /**< Sentinel: first valid unit value */
    IOG_ITEM_UNIT_PACKETS        = IOG_ITEM_UNIT_FIRST,     /**< Plot packet count per interval */
    IOG_ITEM_UNIT_BYTES,                                    /**< Plot total byte count per interval */
    IOG_ITEM_UNIT_BITS,                                     /**< Plot total bit count per interval */
    IOG_ITEM_UNIT_CALC_SUM,                                 /**< Plot sum of a field's values per interval */
    IOG_ITEM_UNIT_CALC_FRAMES,                              /**< Plot frame count matching the display filter per interval */
    IOG_ITEM_UNIT_CALC_FIELDS,                              /**< Plot count of field occurrences per interval */
    IOG_ITEM_UNIT_CALC_MAX,                                 /**< Plot maximum field value per interval */
    IOG_ITEM_UNIT_CALC_MIN,                                 /**< Plot minimum field value per interval */
    IOG_ITEM_UNIT_CALC_AVERAGE,                             /**< Plot average field value per interval */
    IOG_ITEM_UNIT_CALC_THROUGHPUT,                          /**< Plot throughput (bits or bytes per second) per interval */
    IOG_ITEM_UNIT_CALC_LOAD,                                /**< Plot load average (e.g. for response-time fields) per interval */
    IOG_ITEM_UNIT_CALC_NSHANNON,                            /**< Plot Normalized Shannon entropy of the filter fields values */
    IOG_ITEM_UNIT_CALC_DISTINCT,                            /**< Plot Distinct Value of the filter fields values */
    IOG_ITEM_UNIT_LAST       = IOG_ITEM_UNIT_CALC_DISTINCT, /**< Sentinel: last valid unit value */
    NUM_IOG_ITEM_UNITS                                      /**< Sentinel: total number of unit values */
} io_graph_item_unit_t;

#define TOP_N 10

/**
 * @brief Defines an element of the TOP N.
 *
 */
typedef struct {
    void *hkey;
    uint32_t count;
} top_entry_t;

/**
 * @brief Defines the TOP N data structure.
 *
 */
typedef struct {
    top_entry_t *items[TOP_N];
    uint8_t count;
    uint32_t min_count;
} top_list_t;

/**
 * @brief A Distribution structure for storing keys and their associated values.
 *
 * The distribution itself is stored as a GHashTable,
 * and it was built by processing total_packets packets.
 * To make readings faster particularly once the frozen state is reached,
 * some members are computed only once/read x times eventually.
 * Except late_packets which tracks packets that couldn't be processed in their
 * appropriate bucket (because of a merged PCAP, or delayed capturing).
 * Once the distribution is no more accepting entries, it is in frozen state.
 *
 */
typedef struct {
    GHashTable *joint_counts; /**< Distribution key */
    uint32_t total_packets;   /**< Total Number of packets seen */
    double entropy;           /**< Once in frozen state, the computed N-Shannon entropy */
    uint32_t distinct;        /**< Once in frozen state, the computed Distinct (cardinality) value */
    uint32_t late_packets;    /**< Once in frozen state, the number of late packets that couldn't be added */
    bool frozen;              /**< True when it's already in frozen state */
    top_list_t *top;          /**< Top N elements, if applicable (Distinct) */
} io_graph_distribution_t;

/**
 * @brief A Distribution configuration storing which indexes are necessary for building the Distribution structure (io_graph_distribution_t)
 */
typedef struct {
    GArray *hf_indexes;
    bool    fillsTop;         /**< True if Top N must be filled */
} io_graph_distribution_cfg_t;

/**
 * @brief Accumulated statistics for all frames falling within a single I/O graph time interval.
 *
 * @note @p frames and @p bytes are always computed regardless of the active
 *       ::io_graph_item_unit_t.  The min/max union members use 64-bit integers
 *       rather than doubles so that the originating frame number can be tracked
 *       exactly; values are only converted to double at plot time.  Totals use
 *       double to avoid overflow across large intervals.
 */
typedef struct _io_graph_item_t {
    uint32_t frames;  /**< Number of frames in this interval (always computed) */
    uint64_t bytes;   /**< Total bytes across all frames in this interval (always computed) */
    uint64_t fields;  /**< Number of field occurrences accumulated in this interval */

    /** Maximum field value observed in this interval. */
    union {
        nstime_t time_max;   /**< Maximum value for relative/absolute time fields */
        double   double_max; /**< Maximum value for floating-point fields */
        int64_t  int_max;    /**< Maximum value for signed integer fields */
        uint64_t uint_max;   /**< Maximum value for unsigned integer fields */
    };

    /** Minimum field value observed in this interval. */
    union {
        nstime_t time_min;   /**< Minimum value for relative/absolute time fields */
        double   double_min; /**< Minimum value for floating-point fields */
        int64_t  int_min;    /**< Minimum value for signed integer fields */
        uint64_t uint_min;   /**< Minimum value for unsigned integer fields */
    };

    /** Running total of field values accumulated in this interval (used for average and sum). */
    union {
        nstime_t time_tot;   /**< Cumulative total for relative/absolute time fields */
        double   double_tot; /**< Cumulative total for numeric fields */
    };

    uint32_t first_frame_in_invl; /**< Frame number of the first frame in this interval */
    uint32_t min_frame_in_invl;   /**< Frame number of the frame that produced the minimum value */
    uint32_t max_frame_in_invl;   /**< Frame number of the frame that produced the maximum value */
    uint32_t last_frame_in_invl;  /**< Frame number of the last frame in this interval */

    io_graph_distribution_t *distribution;  /**< Distribution structure for either N-Shannon or Distinct operators, may be NULL */
} io_graph_item_t;

/** Initialize a distribution.
 *
 * @param distribution [in,out] The distribution to initialize.
 */
void io_graph_distribution_init(io_graph_distribution_t *distribution);

/** Add one packet occurence to the distribution.
 *
 * @param distribution [in,out] The distribution to update.
 * @param edt [in] Dissection information for advanced statistics. May be NULL.
 * @param cfg [in] The distribution configuration (list of fields).
 * @return true if the update was successful, otherwise false.
 */
bool io_graph_distribution_record(io_graph_distribution_t **distribution, const epan_dissect_t *edt,
                             const io_graph_distribution_cfg_t *cfg);

/** Add one packet to the distribution of an item.
 *
 * @param item [in,out] The bucket to update.
 * @param edt [in] Dissection information for advanced statistics. May be NULL.
 * @param cfg [in] The distribution configuration (list of fields).
 * @return true if the update was successful, otherwise false.
 */
bool io_graph_distribution_update(io_graph_item_t *item, const epan_dissect_t *edt,
                             const io_graph_distribution_cfg_t *cfg);

/** Free an io_graph_distribution_t and set the pointer to NULL.
 *
 * @param distribution [in,out] Address of the pointer to free (may point to NULL).
 */
void io_graph_distribution_reset(io_graph_distribution_t **distribution);

/** Get the Normalized Shannon entropy value of an item's distribution.
 *
 * @param distribution [in,out] Address of the distribution to get Shannon's value from.
 */
double io_graph_nshannon_get(io_graph_distribution_t *distribution);

/** Freeze the entropy value of an item's distribution, and release the underlying data.
 *
 * @param distribution [in,out] Address of the distribution to freeze.
 */
void io_graph_nshannon_freeze(io_graph_distribution_t *distribution);

/** Get the Distinct value of an item's distribution.
 *
 * @param distribution [in,out] Address of the distribution to get Cardinality's value from.
 */
uint32_t io_graph_distinct_get(io_graph_distribution_t *distribution);

/** Freeze the cardinality value of an item's distribution, and release the underlying data.
 *
 * @param distribution [in,out] Address of the distribution to freeze.
 */
void io_graph_distinct_freeze(io_graph_distribution_t *distribution);

/** Calculate the Normalized Shannon entropy value of a distribution.
 *
 * @param distribution [in,out] The distribution to calculate.
 * @return The computed value, a decimal value between 0 and 1.
 */
double io_graph_nshannon_calculate(io_graph_distribution_t *distribution);

/** Calculate the Distinct value of a distribution.
 *
 * @param distribution [in,out] The distribution to calculate.
 * @return The computed value, a positive integer.
 */
uint32_t io_graph_distinct_calculate(io_graph_distribution_t *distribution);

/** Return the Top list of a distribution.
 *
 * @param distribution [in] The distribution to get the Top list from.
 * @return The Top N list.
 */
top_list_t *get_top_list(const io_graph_distribution_t *distribution);

/** Reset (zero) an io_graph_item_t.
 *
 * @param items [in,out] Array containing the items to reset.
 * @param count [in] The number of items in the array.
 */
static inline void
reset_io_graph_items(io_graph_item_t *items, size_t count, int hf_index _U_) {
    io_graph_item_t *item;
    size_t i;

    for (i = 0; i < count; i++) {
        item = &items[i];

        item->frames     = 0;
        item->bytes      = 0;
        item->fields     = 0;
        item->first_frame_in_invl = 0;
        item->min_frame_in_invl = 0;
        item->max_frame_in_invl = 0;
        item->last_frame_in_invl  = 0;

        nstime_set_zero(&item->time_max);
        nstime_set_zero(&item->time_min);
        nstime_set_zero(&item->time_tot);

        io_graph_distribution_reset(&item->distribution);

#if 0
        /* XXX - On C, type punning is explicitly allowed since C99 so
         * setting the nstime_t values to 0 is always sufficient.
         * On C++ that appears technically to be undefined behavior (though
         * I don't know of any compilers for which it doesn't work and I
         * can't get UBSAN to complain about it) and this would be safer.
         */
        if (hf_index > 0) {

            switch (proto_registrar_get_ftype(hf_index)) {

            case FT_INT8:
            case FT_INT16:
            case FT_INT24:
            case FT_INT32:
            case FT_INT40:
            case FT_INT48:
            case FT_INT56:
            case FT_INT64:
                item->int_max = 0;
                item->int_min = 0;
                item->double_tot = 0;
                break;

            case FT_UINT8:
            case FT_UINT16:
            case FT_UINT24:
            case FT_UINT32:
            case FT_UINT40:
            case FT_UINT48:
            case FT_UINT56:
            case FT_UINT64:
                item->uint_max = 0;
                item->uint_min = 0;
                item->double_tot = 0;
                break;

            case FT_DOUBLE:
            case FT_FLOAT:
                item->double_max = 0;
                item->double_min = 0;
                item->double_tot = 0;
                break;

            case FT_RELATIVE_TIME:
                nstime_set_zero(&item->time_max);
                nstime_set_zero(&item->time_min);
                nstime_set_zero(&item->time_tot);
                break;

            default:
                break;
            }
        }
#endif
    }
}

/** Get the interval (array index) for a packet
 *
 * It is up to the caller to determine if the return value is valid.
 *
 * @param [in] pinfo Packet of interest.
 * @param [in] interval Time interval in microseconds
 * @return Array index on success, -1 on failure.
 *
 * @note pinfo->rel_ts, and hence the index, is not affected by ignoring
 * frames.
 */
int64_t get_io_graph_index(packet_info *pinfo, int interval);

/** Check field and item unit compatibility
 *
 * @param field_name [in] Header field name to check
 * @param hf_index [out] Assigned the header field index corresponding to field_name if valid.
 *                       Can be NULL.
 * @param item_unit [in] The type of unit to calculate. From IOG_ITEM_UNITS.
 * @param type_unit_name [in] The name of the first unit type (i.e. Packets or Events)
 * @return NULL if compatible, otherwise an error string. The string must
 *         be freed by the caller.
 */
GString *check_field_unit(const char *field_name, int *hf_index, io_graph_item_unit_t item_unit, const char* type_unit_name);

/** Get the value at the given interval (idx) for the current value unit.
 *
 * @param items [in] Array containing the item to get.
 * @param val_units [in] The type of unit to calculate. From IOG_ITEM_UNITS.
 * @param idx [in] Index of the item to get.
 * @param hf_index [in] Header field index for advanced statistics.
 * @param cap_file [in] Capture file.
 * @param interval [in] Timing interval in ms.
 * @param cur_idx [in] Current index.
 * @param asAOT [in] Interpret when possible the value as an Average Over Time.
 */
double get_io_graph_item(const io_graph_item_t *items, io_graph_item_unit_t val_units, int idx, int hf_index, const capture_file *cap_file, int interval, int cur_idx, bool asAOT);

/** Update the values of an io_graph_item_t.
 *
 * Frame and byte counts are always calculated. If edt is non-NULL advanced
 * statistics are calculated using hfindex.
 *
 * @param items [in,out] Array containing the item to update.
 * @param idx [in] Index of the item to update.
 * @param pinfo [in] Packet containing update information.
 * @param edt [in] Dissection information for advanced statistics. May be NULL.
 * @param hf_index [in] Header field index for advanced statistics.
 * @param item_unit [in] The type of unit to calculate. From IOG_ITEM_UNITS.
 * @param interval [in] Timing interval in μs.
 * @param distribution_cfg [in] A distribution configuration (as hf indexes). May be NULL.
 * @return true if the update was successful, otherwise false.
 */
static inline bool
update_io_graph_item(io_graph_item_t *items, int idx, packet_info *pinfo, epan_dissect_t *edt, int hf_index, int item_unit, uint32_t interval,
                     const io_graph_distribution_cfg_t *distribution_cfg) {
    io_graph_item_t *item = &items[idx];

    /* Set the first and last frame num in current interval matching the target field+filter  */
    if (item->first_frame_in_invl == 0) {
        item->first_frame_in_invl = pinfo->num;
    }
    item->last_frame_in_invl = pinfo->num;

    /* NSHANNON and DISTINCT. XXX - they are kept isolated for now.
     * Unlike other operators, we are not updating the volumetric counters (frames, bytes,..).
     * We call .c functions or we would go through too many include dependencies and loops.
     * XXX - In the case of late packets, should we return false ?
     */
    if(item_unit == IOG_ITEM_UNIT_CALC_NSHANNON) {
        io_graph_distribution_update(item, edt, distribution_cfg);
        return true;
    }

    if(item_unit == IOG_ITEM_UNIT_CALC_DISTINCT) {
        io_graph_distribution_update(item, edt, distribution_cfg);
        return true;
    }

    if (edt && hf_index >= 0) {
        GPtrArray *gp;
        unsigned i;

        gp = proto_get_finfo_ptr_array(edt->tree, hf_index);
        if (!gp) {
            return false;
        }

        /* Update the appropriate counters. If fields == 0, this is the first seen
         *  value so set any min/max values accordingly. */
        for (i=0; i < gp->len; i++) {
            int64_t new_int64;
            uint64_t new_uint64;
            float new_float;
            double new_double;
            const nstime_t *new_time;

            switch (proto_registrar_get_ftype(hf_index)) {
            case FT_UINT8:
            case FT_UINT16:
            case FT_UINT24:
            case FT_UINT32:
                new_uint64 = fvalue_get_uinteger(((field_info *)gp->pdata[i])->value);

                if ((new_uint64 > item->uint_max) || (item->fields == 0)) {
                    item->uint_max = new_uint64;
                    item->max_frame_in_invl = pinfo->num;
                }
                if ((new_uint64 < item->uint_min) || (item->fields == 0)) {
                    item->uint_min = new_uint64;
                    item->min_frame_in_invl = pinfo->num;
                }
                item->double_tot += (double)new_uint64;
                item->fields++;
                break;
            case FT_INT8:
            case FT_INT16:
            case FT_INT24:
            case FT_INT32:
                new_int64 = fvalue_get_sinteger(((field_info *)gp->pdata[i])->value);
                if ((new_int64 > item->int_max) || (item->fields == 0)) {
                    item->int_max = new_int64;
                    item->max_frame_in_invl = pinfo->num;
                }
                if ((new_int64 < item->int_min) || (item->fields == 0)) {
                    item->int_min = new_int64;
                    item->min_frame_in_invl = pinfo->num;
                }
                item->double_tot += (double)new_int64;
                item->fields++;
                break;
            case FT_UINT40:
            case FT_UINT48:
            case FT_UINT56:
            case FT_UINT64:
                new_uint64 = fvalue_get_uinteger64(((field_info *)gp->pdata[i])->value);
                if ((new_uint64 > item->uint_max) || (item->fields == 0)) {
                    item->uint_max = new_uint64;
                    item->max_frame_in_invl = pinfo->num;
                }
                if ((new_uint64 < item->uint_min) || (item->fields == 0)) {
                    item->uint_min = new_uint64;
                    item->min_frame_in_invl = pinfo->num;
                }
                item->double_tot += (double)new_uint64;
                item->fields++;
                break;
            case FT_INT40:
            case FT_INT48:
            case FT_INT56:
            case FT_INT64:
                new_int64 = fvalue_get_sinteger64(((field_info *)gp->pdata[i])->value);
                if ((new_int64 > item->int_max) || (item->fields == 0)) {
                    item->int_max = new_int64;
                    item->max_frame_in_invl = pinfo->num;
                }
                if ((new_int64 < item->int_min) || (item->fields == 0)) {
                    item->int_min = new_int64;
                    item->min_frame_in_invl = pinfo->num;
                }
                item->double_tot += (double)new_int64;
                item->fields++;
                break;
            case FT_FLOAT:
                new_float = (float)fvalue_get_floating(((field_info *)gp->pdata[i])->value);
                if ((new_float > item->double_max) || (item->fields == 0)) {
                    item->double_max = new_float;
                    item->max_frame_in_invl = pinfo->num;
                }
                if ((new_float < item->double_min) || (item->fields == 0)) {
                    item->double_min = new_float;
                    item->min_frame_in_invl = pinfo->num;
                }
                item->double_tot += new_float;
                item->fields++;
                break;
            case FT_DOUBLE:
                new_double = fvalue_get_floating(((field_info *)gp->pdata[i])->value);
                if ((new_double > item->double_max) || (item->fields == 0)) {
                    item->double_max = new_double;
                    item->max_frame_in_invl = pinfo->num;
                }
                if ((new_double < item->double_min) || (item->fields == 0)) {
                    item->double_min = new_double;
                    item->min_frame_in_invl = pinfo->num;
                }
                item->double_tot += new_double;
                item->fields++;
                break;
            case FT_RELATIVE_TIME:
                new_time = fvalue_get_time(((field_info *)gp->pdata[i])->value);

                switch (item_unit) {
                case IOG_ITEM_UNIT_CALC_LOAD:
                {
                    uint64_t t, pt; /* time in us */
                    int j;
                    /*
                     * Add the time this call spanned each interval according to
                     * its contribution to that interval.
                     * If the call time is negative (unlikely, requires both an
                     * out of order capture file plus retransmission), ignore.
                     */
                    const nstime_t time_zero = NSTIME_INIT_ZERO;
                    if (nstime_cmp(new_time, &time_zero) < 0) {
                        break;
                    }
                    t = new_time->secs;
                    t = t * 1000000 + new_time->nsecs / 1000;
                    j = idx;
                    /*
                     * Handle current interval
                     * This cannot be negative, because get_io_graph_index
                     * returns an invalid interval if so.
                     */
                    pt = pinfo->rel_ts.secs * 1000000 + pinfo->rel_ts.nsecs / 1000;
                    pt = pt % interval;
                    if (pt > t) {
                        pt = t;
                    }
                    while (t) {
                        io_graph_item_t *load_item;

                        load_item = &items[j];
                        load_item->time_tot.nsecs += (int) (pt * 1000);
                        if (load_item->time_tot.nsecs > 1000000000) {
                            load_item->time_tot.secs++;
                            load_item->time_tot.nsecs -= 1000000000;
                        }
                        load_item->fields++;

                        if (j == 0) {
                            break;
                        }
                        j--;
                        t -= pt;
                        if (t > (uint64_t) interval) {
                            pt = (uint64_t) interval;
                        } else {
                            pt = t;
                        }
                    }
                    break;
                }
                default:
                    if ( (nstime_cmp(new_time, &item->time_max) > 0)
                         || (item->fields == 0)) {
                        item->time_max = *new_time;
                        item->max_frame_in_invl = pinfo->num;
                    }
                    if ( (nstime_cmp(new_time, &item->time_min) < 0)
                         || (item->fields == 0)) {
                        item->time_min = *new_time;
                        item->min_frame_in_invl = pinfo->num;
                    }
                    nstime_add(&item->time_tot, new_time);
                    item->fields++;
                }
                break;
            default:
                if ((item_unit == IOG_ITEM_UNIT_CALC_FRAMES) ||
                    (item_unit == IOG_ITEM_UNIT_CALC_FIELDS)) {
                    /*
                     * It's not an integeresque type, but
                     * all we want to do is count it, so
                     * that's all right.
                     */
                    item->fields++;
                }
                else {
                    /*
                     * "Can't happen"; see the "check that the
                     * type is compatible" check in
                     * filter_callback().
                     */
                    ws_assert_not_reached();
                }
                break;
            }
        }
    }

    item->frames++;
    item->bytes += pinfo->fd->pkt_len;

    return true;
}


#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __IO_GRAPH_ITEM_H__ */
