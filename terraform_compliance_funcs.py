"""مولّد تلقائياً — مكتبة terraform_compliance لـ APL.

مكتبة terraform_compliance للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية terraform_compliance، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

TERRAFORM_COMPLIANCE_FUNCS = {
    "تيرافورم_كومبليانك_ستيبس_تيرين_استثناء_ريساورسيس": "terraform_compliance.steps.terrain.exclude_resources",
    "تيرافورم_كومبليانك_ستيبس_تيرين_انتظار_فور_وسير_ينبوت": "terraform_compliance.steps.terrain.wait_for_user_input",
    "تيرافورم_كومبليانك_ستيبس_تيرين_بارس_ين_ستيب_فاريابليس": "terraform_compliance.steps.terrain.parse_in_step_variables",
    "تيرافورم_كومبليانك_ستيبس_تيرين_حمّل_تيرافورم_بيانات": "terraform_compliance.steps.terrain.load_terraform_data",
    "تيرافورم_كومبليانك_ستيبس_ثين_بروبيرتي_هل_ينابليد_بروبيرتي_هل_ينابليد": "terraform_compliance.steps.then.property_is_enabled.property_is_enabled",
    "تيرافورم_كومبليانك_ستيبس_ثين_سيكوريتي_جمّع_ريلاتيد_يت_شرط_هاف_بروتو_بروتوكول_اند_بورت_بورت_فور_سيدر": "terraform_compliance.steps.then.security_group_related.it_condition_have_proto_protocol_and_port_port_for_cidr",
    "تيرافورم_كومبليانك_ستيبس_ثين_يت_موست_بي_ين_يت_موست_بي_ين": "terraform_compliance.steps.then.it_must_be_in.it_must_be_in",
    "تيرافورم_كومبليانك_ستيبس_ثين_يت_موست_نوت_بي_ين_يت_موست_نوت_بي_ين": "terraform_compliance.steps.then.it_must_not_be_in.it_must_not_be_in",
    "تيرافورم_كومبليانك_ستيبس_ثين_يت_موست_هاف_ريفيرينك_ادريس_ريفيرينسيد_يت_موست_هاف_ريفيرينك_ادريس_ريفيرينسيد": "terraform_compliance.steps.then.it_must_have_reference_address_referenced.it_must_have_reference_address_referenced",
    "تيرافورم_كومبليانك_ستيبس_ثين_يت_موست_يحتوي_سوميثينج_يت_موست_نوت_يحتوي_سوميثينج": "terraform_compliance.steps.then.it_must_contain_something.it_must_not_contain_something",
    "تيرافورم_كومبليانك_ستيبس_ثين_يت_موست_يحتوي_سوميثينج_يت_موست_يحتوي_سوميثينج": "terraform_compliance.steps.then.it_must_contain_something.it_must_contain_something",
    "تيرافورم_كومبليانك_ستيبس_ثين_يتس_قيمة_شرط_بي_نول_يتس_قيمة_شرط_بي_نول": "terraform_compliance.steps.then.its_value_condition_be_null.its_value_condition_be_null",
    "تيرافورم_كومبليانك_ستيبس_ثين_يتس_قيمة_شرط_طابق_ث_سيرتش_ريجيكس_أي_من_يتس_قيم_شرط_طابق_ث_سيرتش_ريجيكس_ريجيكس": "terraform_compliance.steps.then.its_value_condition_match_the_search_regex.any_of_its_values_condition_match_the_search_regex_regex",
    "تيرافورم_كومبليانك_ستيبس_ثين_يتس_قيمة_شرط_طابق_ث_سيرتش_ريجيكس_يتس_سينجولار_قيمة_شرط_طابق_ث_سيرتش_ريجيكس_ريجيكس": "terraform_compliance.steps.then.its_value_condition_match_the_search_regex.its_singular_value_condition_match_the_search_regex_regex",
    "تيرافورم_كومبليانك_ستيبس_ثين_يتس_قيمة_شرط_طابق_ث_سيرتش_ريجيكس_يتس_قيمة_شرط_طابق_ث_سيرتش_ريجيكس_ريجيكس": "terraform_compliance.steps.then.its_value_condition_match_the_search_regex.its_value_condition_match_the_search_regex_regex",
    "تيرافورم_كومبليانك_ستيبس_ثين_يتس_قيمة_شرط_يحتوي_يتس_قيمة_شرط_يحتوي": "terraform_compliance.steps.then.its_value_condition_contain.its_value_condition_contain",
    "تيرافورم_كومبليانك_ستيبس_ثين_يتس_مفتاح_شرط_بي_قيمة_يتس_مفتاح_شرط_بي_قيمة": "terraform_compliance.steps.then.its_key_condition_be_value.its_key_condition_be_value",
    "تيرافورم_كومبليانك_ستيبس_ثين_ينتيربولاتيونس_ي_سطّح_يفيريثينج_فاوند": "terraform_compliance.steps.then.interpolations.i_flatten_everything_found",
    "تيرافورم_كومبليانك_ستيبس_جيفين_ي_هاف_اسم_سيكتيون_كونفيجوريد_ي_هاف_اسم_سيكتيون_كونفيجوريد": "terraform_compliance.steps.given.i_have_name_section_configured.i_have_name_section_configured",
    "تيرافورم_كومبليانك_ستيبس_ستيبس_غلاف": "terraform_compliance.steps.steps.wrapper",
    "تيرافورم_كومبليانك_ستيبس_ستيبس_يت_فيلس": "terraform_compliance.steps.steps.it_fails",
    "تيرافورم_كومبليانك_ستيبس_ستيبس_يتس_قيمة_شرط_يكوال": "terraform_compliance.steps.steps.its_value_condition_equal",
    "تيرافورم_كومبليانك_ستيبس_وهين_ماثس_ي_اكتيون_ثيم": "terraform_compliance.steps.when.maths.i_action_them",
    "تيرافورم_كومبليانك_ستيبس_وهين_ماثس_ي_يكسبيكت_ث_نتيجة_هل_وبيراتور_ثان_رقم": "terraform_compliance.steps.when.maths.i_expect_the_result_is_operator_than_number",
    "تيرافورم_كومبليانك_ستيبس_وهين_يت_يحتوي_سوميثينج_يت_دويس_نوت_هاف_سوميثينج": "terraform_compliance.steps.when.it_contains_something.it_does_not_have_something",
    "تيرافورم_كومبليانك_ستيبس_وهين_يت_يحتوي_سوميثينج_يت_يحتوي_سوميثينج_ولد": "terraform_compliance.steps.when.it_contains_something.it_contains_something_old",
    "تيرافورم_كومبليانك_ستيبس_وهين_يت_يحتوي_سوميثينج_يت_يملك_سوميثينج": "terraform_compliance.steps.when.it_contains_something.it_has_something",
    "تيرافورم_كومبليانك_ستيبس_وهين_يتس_مفتاح_ميتاداتا_يملك_سوميثينج_يتس_مفتاح_ميتاداتا_يملك_سوميثينج": "terraform_compliance.steps.when.its_key_metadata_has_something.its_key_metadata_has_something",
    "تيرافورم_كومبليانك_ستيبس_وهين_يتس_مفتاح_هل_قيمة_يتس_مفتاح_هل_قيمة": "terraform_compliance.steps.when.its_key_is_value.its_key_is_value",
    "تيرافورم_كومبليانك_ستيبس_وهين_يتس_مفتاح_هل_قيمة_يتس_مفتاح_هل_نوت_قيمة": "terraform_compliance.steps.when.its_key_is_value.its_key_is_not_value",
    "تيرافورم_كومبليانك_كومون_بد_تاجس_لوك_فور_بد_تاجس": "terraform_compliance.common.bdd_tags.look_for_bdd_tags",
    "تيرافورم_كومبليانك_كومون_بيب_هيلبير_رينستال_راديش": "terraform_compliance.common.pip_helper.reinstall_radish",
    "تيرافورم_كومبليانك_كومون_تيرافورم_فيليس_جلب_بلاتفورم_ديتيلس": "terraform_compliance.common.terraform_files.get_platform_details",
    "تيرافورم_كومبليانك_كومون_تيرافورم_فيليس_دونلود_تيرافورم": "terraform_compliance.common.terraform_files.download_terraform",
    "تيرافورم_كومبليانك_كومون_تيرافورم_فيليس_ديتيكت_ريكويريد_تيرافورم_فيرسيون": "terraform_compliance.common.terraform_files.detect_required_terraform_version",
    "تيرافورم_كومبليانك_كومون_تيرافورم_فيليس_كونفيرت_تيرافورم_بلان_إلى_جسون": "terraform_compliance.common.terraform_files.convert_terraform_plan_to_json",
    "تيرافورم_كومبليانك_كومون_تيرافورم_فيليس_وهيتش": "terraform_compliance.common.terraform_files.which",
    "تيرافورم_كومبليانك_كومون_خطأ_هاندلينج_خطأ": "terraform_compliance.common.error_handling.Error",
    "تيرافورم_كومبليانك_كومون_خطأ_هاندلينج_غلاف_خطأ": "terraform_compliance.common.error_handling.WrapperError",
    "تيرافورم_كومبليانك_كومون_ديفاولتس_ديفاولتس": "terraform_compliance.common.defaults.Defaults",
    "تيرافورم_كومبليانك_كومون_ديفاولتس_ديفاولتس_ديتيكت_تيرم": "terraform_compliance.common.defaults.Defaults.detect_term",
    "تيرافورم_كومبليانك_كومون_ديفاولتس_ديفاولتس_نو_كولاوريد_اوتبوت": "terraform_compliance.common.defaults.Defaults.no_coloured_output",
    "تيرافورم_كومبليانك_كومون_ريدابل_بلان_ريدابل_بلان": "terraform_compliance.common.readable_plan.ReadablePlan",
    "تيرافورم_كومبليانك_كومون_ريدابل_دير_ريدابل_دير": "terraform_compliance.common.readable_dir.ReadableDir",
    "تيرافورم_كومبليانك_كومون_هيلبير_ابحث_ريجيكس_مفتاح_ين_قاموس_قيم": "terraform_compliance.common.helper.seek_regex_key_in_dict_values",
    "تيرافورم_كومبليانك_كومون_هيلبير_ابحث_قيمة_ين_قاموس": "terraform_compliance.common.helper.seek_value_in_dict",
    "تيرافورم_كومبليانك_كومون_هيلبير_ابحث_مفتاح_ين_قاموس": "terraform_compliance.common.helper.seek_key_in_dict",
    "تيرافورم_كومبليانك_كومون_هيلبير_احذف_كونستانت_قيم": "terraform_compliance.common.helper.remove_constant_values",
    "تيرافورم_كومبليانك_كومون_هيلبير_احذف_ماونتيد_ريساورسيس": "terraform_compliance.common.helper.remove_mounted_resources",
    "تيرافورم_كومبليانك_كومون_هيلبير_ار_نيتوركس_سام": "terraform_compliance.common.helper.are_networks_same",
    "تيرافورم_كومبليانك_كومون_هيلبير_بيثون_فيرسيون_تشيك": "terraform_compliance.common.helper.python_version_check",
    "تيرافورم_كومبليانك_كومون_هيلبير_ترانسفورم_اسج_ستيل_تاجس": "terraform_compliance.common.helper.transform_asg_style_tags",
    "تيرافورم_كومبليانك_كومون_هيلبير_تشيك_يف_سيدر": "terraform_compliance.common.helper.check_if_cidr",
    "تيرافورم_كومبليانك_كومون_هيلبير_جد_روت_حسب_مفتاح": "terraform_compliance.common.helper.find_root_by_key",
    "تيرافورم_كومبليانك_كومون_هيلبير_جسونيفي": "terraform_compliance.common.helper.jsonify",
    "تيرافورم_كومبليانك_كومون_هيلبير_جلب_ريساورك_ادريس_قائمة_فروم_ستاش": "terraform_compliance.common.helper.get_resource_address_list_from_stash",
    "تيرافورم_كومبليانك_كومون_هيلبير_جلب_ريساورك_اسم_فروم_ستاش": "terraform_compliance.common.helper.get_resource_name_from_stash",
    "تيرافورم_كومبليانك_كومون_هيلبير_جلب_موست_تشيلد_مودول": "terraform_compliance.common.helper.get_most_child_module",
    "تيرافورم_كومبليانك_كومون_هيلبير_ريكورسيف_جسونيفي": "terraform_compliance.common.helper.recursive_jsonify",
    "تيرافورم_كومبليانك_كومون_هيلبير_ستريب_يتيراتيونس": "terraform_compliance.common.helper.strip_iterations",
    "تيرافورم_كومبليانك_كومون_هيلبير_سطّح": "terraform_compliance.common.helper.flatten",
    "تيرافورم_كومبليانك_كومون_هيلبير_سطّح_قائمة": "terraform_compliance.common.helper.flatten_list",
    "تيرافورم_كومبليانك_كومون_هيلبير_سيرتش_ريجيكس_ين_قائمة": "terraform_compliance.common.helper.search_regex_in_list",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق": "terraform_compliance.common.helper.Match",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_ابحث_ريجيكس_مفتاح_ين_قاموس_قيم": "terraform_compliance.common.helper.Match.seek_regex_key_in_dict_values",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_ابحث_قيمة_ين_قاموس": "terraform_compliance.common.helper.Match.seek_value_in_dict",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_ابحث_مفتاح_ين_قاموس": "terraform_compliance.common.helper.Match.seek_key_in_dict",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_جزئية": "terraform_compliance.common.helper.Match.issubset",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_جلب": "terraform_compliance.common.helper.Match.get",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_ريجيكس_طابق": "terraform_compliance.common.helper.Match.regex_match",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_يحتوي": "terraform_compliance.common.helper.Match.contains",
    "تيرافورم_كومبليانك_كومون_هيلبير_طابق_يكوالس": "terraform_compliance.common.helper.Match.equals",
    "تيرافورم_كومبليانك_كومون_هيلبير_قاموس_ميرج": "terraform_compliance.common.helper.dict_merge",
    "تيرافورم_كومبليانك_كومون_هيلبير_كونفيرت_ريساورك_نوع": "terraform_compliance.common.helper.convert_resource_type",
    "تيرافورم_كومبليانك_كومون_هيلبير_ميرج_ديكتس": "terraform_compliance.common.helper.merge_dicts",
    "تيرافورم_كومبليانك_كومون_هيلبير_نول": "terraform_compliance.common.helper.Null",
    "تيرافورم_كومبليانك_كومون_هيلبير_هل_قائمة_من_قاموس": "terraform_compliance.common.helper.is_list_of_dict",
    "تيرافورم_كومبليانك_كومون_هيلبير_هل_مفتاح_يكسيست": "terraform_compliance.common.helper.is_key_exist",
    "تيرافورم_كومبليانك_كومون_هيلبير_هل_يب_ين_سيدر": "terraform_compliance.common.helper.is_ip_in_cidr",
    "تيرافورم_كومبليانك_كومون_هيلبير_يمبتي_ستاش": "terraform_compliance.common.helper.EmptyStash",
    "تيرافورم_كومبليانك_كومون_يكسيبتيونس_تيرافورم_كومبليانك_نوت_يمبليمينتيد": "terraform_compliance.common.exceptions.TerraformComplianceNotImplemented",
    "تيرافورم_كومبليانك_كومون_يكسيبتيونس_تيرافورم_كومبليانك_ينتيرنال_فيلور": "terraform_compliance.common.exceptions.TerraformComplianceInternalFailure",
    "تيرافورم_كومبليانك_كومون_يكسيبتيونس_تيرافورم_كومبليانك_ينفاليد_إعداد": "terraform_compliance.common.exceptions.TerraformComplianceInvalidConfig",
    "تيرافورم_كومبليانك_كومون_يكسيبتيونس_تيرافورم_كومبليانك_ينفاليد_بيانات": "terraform_compliance.common.exceptions.TerraformComplianceInvalidData",
    "تيرافورم_كومبليانك_كومون_يكسيبتيونس_تيرافورم_كومبليانك_ينفاليد_كونفيجوراتيون_نوع": "terraform_compliance.common.exceptions.TerraformComplianceInvalidConfigurationType",
    "تيرافورم_كومبليانك_كومون_يكسيبتيونس_فيلور": "terraform_compliance.common.exceptions.Failure",
    "تيرافورم_كومبليانك_مين_ارج_هاندلينج": "terraform_compliance.main.ArgHandling",
    "تيرافورم_كومبليانك_مين_كلي": "terraform_compliance.main.cli",
    "تيرافورم_كومبليانك_مين_كلينوب": "terraform_compliance.main.cleanup",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير": "terraform_compliance.extensions.terraform.TerraformParser",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_بارس": "terraform_compliance.extensions.terraform.TerraformParser.parse",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_بروسيس_مودول_كالس": "terraform_compliance.extensions.terraform.TerraformParser.process_module_calls",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_جد_بيانات_حسب_نوع": "terraform_compliance.extensions.terraform.TerraformParser.find_data_by_type",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_جد_ريساورسيس_حسب_نوع": "terraform_compliance.extensions.terraform.TerraformParser.find_resources_by_type",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_جلب_بروفيديرس_فروم_كونفيجوراتيون": "terraform_compliance.extensions.terraform.TerraformParser.get_providers_from_configuration",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_ريميمبير_بعد_ونكنون": "terraform_compliance.extensions.terraform.TerraformParser.remember_after_unknown",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_هل_نوع": "terraform_compliance.extensions.terraform.TerraformParser.is_type",
    "تيرافورم_كومبليانك_يكستينسيونس_تيرافورم_تيرافورم_بارسير_يكستراكت_ريساورك_نوع_فروم_ادريس": "terraform_compliance.extensions.terraform.TerraformParser.extract_resource_type_from_address",
    "تيرافورم_كومبليانك_يكستينسيونس_ذاكرة_مؤقتة_ذاكرة_مؤقتة": "terraform_compliance.extensions.cache.Cache",
    "تيرافورم_كومبليانك_يكستينسيونس_ذاكرة_مؤقتة_ذاكرة_مؤقتة_أغلق": "terraform_compliance.extensions.cache.Cache.close",
    "تيرافورم_كومبليانك_يكستينسيونس_ذاكرة_مؤقتة_ذاكرة_مؤقتة_احذف": "terraform_compliance.extensions.cache.Cache.delete",
    "تيرافورم_كومبليانك_يكستينسيونس_ذاكرة_مؤقتة_ذاكرة_مؤقتة_جلب": "terraform_compliance.extensions.cache.Cache.get",
    "تيرافورم_كومبليانك_يكستينسيونس_ذاكرة_مؤقتة_ذاكرة_مؤقتة_ضبط": "terraform_compliance.extensions.cache.Cache.set",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_سيكوريتي_جمّع": "terraform_compliance.extensions.security_groups.SecurityGroup",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_سيكوريتي_جمّع_رول": "terraform_compliance.extensions.security_groups.SecurityGroupRule",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_سيكوريتي_جمّع_فاليدات": "terraform_compliance.extensions.security_groups.SecurityGroup.validate",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_سيكوريتي_جمّع_موست_فقط_هاف": "terraform_compliance.extensions.security_groups.SecurityGroup.must_only_have",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_سيكوريتي_جمّع_موست_نوت_هاف": "terraform_compliance.extensions.security_groups.SecurityGroup.must_not_have",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_سيكوريتي_جمّع_موست_هاف": "terraform_compliance.extensions.security_groups.SecurityGroup.must_have",
    "تيرافورم_كومبليانك_يكستينسيونس_سيكوريتي_جراوبس_كونفيرت_سينجل_رول_إلى_ا_سج": "terraform_compliance.extensions.security_groups.convert_single_rule_to_a_sg",
    "تيرافورم_كومبليانك_يكستينسيونس_سيلينت_فورماتير_سيلينت_فورماتير": "terraform_compliance.extensions.silent_formatter.SilentFormatter",
    "تيرافورم_كومبليانك_يكستينسيونس_سيلينت_فورماتير_سيلينت_فورماتير_LOAD_IF": "terraform_compliance.extensions.silent_formatter.SilentFormatter.LOAD_IF",
    "تيرافورم_كومبليانك_يكستينسيونس_سيلينت_فورماتير_سيلينت_فورماتير_سيلينت_فورماتير_بعد_يتش_سيناريو": "terraform_compliance.extensions.silent_formatter.SilentFormatter.silent_formatter_after_each_scenario",
    "تيرافورم_كومبليانك_يكستينسيونس_سيلينت_فورماتير_سيلينت_فورماتير_سيلينت_فورماتير_بعد_يتش_فيتور": "terraform_compliance.extensions.silent_formatter.SilentFormatter.silent_formatter_after_each_feature",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب": "terraform_compliance.extensions.override_radish_step.Step",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب_بيندينج": "terraform_compliance.extensions.override_radish_step.Step.pending",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب_بيهاف_ليك": "terraform_compliance.extensions.override_radish_step.Step.behave_like",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب_ديبوج": "terraform_compliance.extensions.override_radish_step.Step.debug",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب_سكيب": "terraform_compliance.extensions.override_radish_step.Step.skip",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب_شغّل": "terraform_compliance.extensions.override_radish_step.Step.run",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_ستيب_ستيب_يمبيد": "terraform_compliance.extensions.override_radish_step.Step.embed",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_هوكيرورس_ابورت": "terraform_compliance.extensions.override_radish_hookerrors.abort",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_هوكيرورس_اكتب_خطأ": "terraform_compliance.extensions.override_radish_hookerrors.write_error",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_هوكيرورس_اكتب_فيلور": "terraform_compliance.extensions.override_radish_hookerrors.write_failure",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_هوكيرورس_هاندل_استثناء": "terraform_compliance.extensions.override_radish_hookerrors.handle_exception",
    "تيرافورم_كومبليانك_يكستينسيونس_وفيريد_راديش_هوكيرورس_هاندل_راديش_يرورس": "terraform_compliance.extensions.override_radish_hookerrors.handle_radish_errors",
    "تيرافورم_كومبليانك_يكستينسيونس_يكست_راديش_بد_ستيب_شرط": "terraform_compliance.extensions.ext_radish_bdd.step_condition",
    "تيرافورم_كومبليانك_يكستينسيونس_يكست_راديش_بد_سكيب_ستيب": "terraform_compliance.extensions.ext_radish_bdd.skip_step",
    "تيرافورم_كومبليانك_يكستينسيونس_يكست_راديش_بد_كوستوم_نوع_أي": "terraform_compliance.extensions.ext_radish_bdd.custom_type_any",
    "تيرافورم_كومبليانك_يكستينسيونس_يكست_راديش_بد_كوستوم_نوع_بروب": "terraform_compliance.extensions.ext_radish_bdd.custom_type_prop",
    "تيرافورم_كومبليانك_يكستينسيونس_يكست_راديش_بد_كوستوم_نوع_سيكتيون": "terraform_compliance.extensions.ext_radish_bdd.custom_type_section",
    "تيرافورم_كومبليانك_يكستينسيونس_يكست_راديش_بد_كوستوم_نوع_شرط": "terraform_compliance.extensions.ext_radish_bdd.custom_type_condition",
}

TERRAFORM_COMPLIANCE_CONSTS = {
    "تيرافورم_كومبليانك_يكستينسيونس_سيلينت_فورماتير_سيلينت_فورماتير_LOAD_بريوريتي": "terraform_compliance.extensions.silent_formatter.SilentFormatter.LOAD_PRIORITY",
}

IMPORT_MODULES = ['terraform_compliance', 'terraform_compliance.common.bdd_tags', 'terraform_compliance.common.defaults', 'terraform_compliance.common.error_handling', 'terraform_compliance.common.exceptions', 'terraform_compliance.common.helper', 'terraform_compliance.common.pip_helper', 'terraform_compliance.common.readable_dir', 'terraform_compliance.common.readable_plan', 'terraform_compliance.common.terraform_files', 'terraform_compliance.extensions.cache', 'terraform_compliance.extensions.ext_radish_bdd', 'terraform_compliance.extensions.override_radish_hookerrors', 'terraform_compliance.extensions.override_radish_step', 'terraform_compliance.extensions.security_groups', 'terraform_compliance.extensions.silent_formatter', 'terraform_compliance.extensions.terraform', 'terraform_compliance.main', 'terraform_compliance.steps.given.i_have_name_section_configured', 'terraform_compliance.steps.steps', 'terraform_compliance.steps.terrain', 'terraform_compliance.steps.then.interpolations', 'terraform_compliance.steps.then.it_must_be_in', 'terraform_compliance.steps.then.it_must_contain_something', 'terraform_compliance.steps.then.it_must_have_reference_address_referenced', 'terraform_compliance.steps.then.it_must_not_be_in', 'terraform_compliance.steps.then.its_key_condition_be_value', 'terraform_compliance.steps.then.its_value_condition_be_null', 'terraform_compliance.steps.then.its_value_condition_contain', 'terraform_compliance.steps.then.its_value_condition_match_the_search_regex', 'terraform_compliance.steps.then.property_is_enabled', 'terraform_compliance.steps.then.security_group_related', 'terraform_compliance.steps.when.it_contains_something', 'terraform_compliance.steps.when.its_key_is_value', 'terraform_compliance.steps.when.its_key_metadata_has_something', 'terraform_compliance.steps.when.maths']
IMPORT_CHECK = r"(?<![\w.])(?:terraform_compliance)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

TERRAFORM_COMPLIANCE_HELP = [
    "# terraform_compliance - مكتبة terraform_compliance للغة APL",
]

_TERRAFORM_COMPLIANCE_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _terraform_compliance_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in TERRAFORM_COMPLIANCE_CONSTS:
        return TERRAFORM_COMPLIANCE_CONSTS[word]
    if word in TERRAFORM_COMPLIANCE_FUNCS:
        return TERRAFORM_COMPLIANCE_FUNCS[word] + (open_paren or "")
    return match.group(0)


def TERRAFORM_COMPLIANCE_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _TERRAFORM_COMPLIANCE_TOKEN.sub(_terraform_compliance_replace, text)
