# frozen_string_literal: true

require_relative "../spec_helper"

RSpec.describe Clover, "vm" do
  let(:user) { create_account }

  let(:project) { project_with_default_policy(user) }

  let(:vm) { Prog::Vm::Nexus.assemble("dummy-public key", project.id, name: "dummy-vm-1").subject }

  describe "unauthenticated" do
    it "not list" do
      get "/project/#{project.ubid}/vm"

      expect(last_response).to have_api_error(401, "must include personal access token in Authorization header")
    end
  end

  describe "authenticated" do
    before do
      login_api
    end

    it "success all vms" do
      Prog::Vm::Nexus.assemble("dummy-public key", project.id, name: "dummy-vm-2", location_id: Location::HETZNER_FSN1_ID)
      Prog::Vm::Nexus.assemble("dummy-public key", project.id, name: "dummy-vm-3", location_id: vm.location_id)

      get "/project/#{project.ubid}/vm"

      expect(last_response.status).to eq(200)
      expect(JSON.parse(last_response.body)["items"].length).to eq(3)
    end

    it "filters by single tag with key and value" do
      vm.update(tags: [{key: "environment", value: "production"}])
      Prog::Vm::Nexus.assemble("dummy-public key", project.id, name: "dummy-vm-2", tags: [{key: "environment", value: "staging"}])

      get "/project/#{project.ubid}/vm?tags=environment:production"

      expect(last_response.status).to eq(200)
      body = JSON.parse(last_response.body)
      expect(body["items"].length).to eq(1)
      expect(body["items"][0]["name"]).to eq("dummy-vm-1")
    end

    it "returns all vms when tags filter is empty" do
      vm.update(tags: [{key: "environment", value: "production"}])

      get "/project/#{project.ubid}/vm?tags="

      expect(last_response.status).to eq(200)
      body = JSON.parse(last_response.body)
      expect(body["items"].length).to eq(1)
      expect(body["items"][0]["name"]).to eq("dummy-vm-1")
    end

    it "filters by multiple tags (AND logic)" do
      vm.update(tags: [{key: "environment", value: "production"}, {key: "team", value: "backend"}])
      Prog::Vm::Nexus.assemble("dummy-public key", project.id, name: "dummy-vm-2", tags: [{key: "environment", value: "production"}, {key: "team", value: "frontend"}])
      Prog::Vm::Nexus.assemble("dummy-public key", project.id, name: "dummy-vm-3", tags: [{key: "environment", value: "staging"}, {key: "team", value: "backend"}])

      get "/project/#{project.ubid}/vm?tags=environment:production,team:backend"

      expect(last_response.status).to eq(200)
      body = JSON.parse(last_response.body)
      expect(body["items"].length).to eq(1)
      expect(body["items"][0]["name"]).to eq("dummy-vm-1")
    end

    it "returns empty when no vms match tag filter" do
      vm.update(tags: [{key: "environment", value: "development"}])

      get "/project/#{project.ubid}/vm?tags=environment:production"

      expect(last_response.status).to eq(200)
      expect(JSON.parse(last_response.body)["items"].length).to eq(0)
    end

    it "returns error when tags are in invalid format" do
      ["environment,team:backend", ",,,", "environment:production,"].each do |invalid_tags|
        get "/project/#{project.ubid}/vm?tags=#{invalid_tags}"

        expect(last_response).to have_api_error(400, "Validation failed for following fields: tags")
      end
    end
  end
end
