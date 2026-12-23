# frozen_string_literal: true

class Clover < Roda
  def paginated_result(dataset, serializer, **serializer_opts)
    opts = typecast_params.convert!(symbolize: true) do |tp|
      tp.str(%w[start_after order_column].freeze)
      tp.pos_int("page_size")
    end
    opts[:serializer] = serializer
    opts[:serializer_opts] = serializer_opts

    dataset.paginated_result(**opts)
  end

  def filter_by_tags(dataset, tags_param)
    return dataset unless tags_param

    tags = tags_param.split(",", -1).map! do |tag|
      key, value = tag.split(":", 2).map(&:strip)
      unless value
        fail Validation::ValidationFailed.new({tags: "Invalid tag format. Expected format: key:value"})
      end
      {key:, value:}
    end
    dataset.where(Sequel.pg_jsonb_op(:tags).contains(tags))
  end
end
