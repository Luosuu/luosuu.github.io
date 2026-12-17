<h2 id="education">Education</h2>

<ul class="experience-timeline">
{% for item in site.data.education.main %}
  <li class="exp-item">
    <div class="exp-header">
      <span class="exp-org">
        {% if item.institution_url %}
        <a href="{{ item.institution_url }}" target="_blank" rel="noopener">{{ item.institution }}</a>
        {% else %}
        {{ item.institution }}
        {% endif %}
      </span>
      <span class="exp-period">{{ item.period }}</span>
    </div>
    <div class="exp-role">
      {{ item.degree }}{% if item.detail %} <span class="exp-sep">·</span> <span class="exp-team">{{ item.detail }}</span>{% endif %}
    </div>
    {% if item.summary %}
    <div class="exp-summary">{{ item.summary }}</div>
    {% endif %}
  </li>
{% endfor %}
</ul>
